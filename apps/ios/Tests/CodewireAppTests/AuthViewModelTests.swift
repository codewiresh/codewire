import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import XCTest
@testable import CodewireApp
@testable import CodewireKit

@MainActor
final class AuthViewModelTests: XCTestCase {
    func testConcurrentCheckExistingToken_sendsOneRefreshAndSignsInBothCallers() async throws {
        let store = InMemoryTokenStore()
        try store.save(TokenInfo(
            accessToken: "expired-access",
            refreshToken: "refresh-1",
            expiresAt: Date(timeIntervalSinceNow: -60)
        ))
        let endpoint = RotatingTokenEndpoint(
            initialRefreshToken: "refresh-1",
            rotatedRefreshToken: "refresh-2",
            rotatedAccessToken: "fresh-access",
            holdFirstRequest: true
        )
        let auth = AuthViewModel(
            environment: .production,
            tokenStore: store,
            session: endpoint
        )

        var firstSignedIn = false
        var secondSignedIn = false

        let first = Task { @MainActor in
            await auth.checkExistingToken()
            firstSignedIn = auth.isAuthenticated
        }
        await endpoint.waitForFirstRequest()

        let second = Task { @MainActor in
            await auth.checkExistingToken()
            secondSignedIn = auth.isAuthenticated
        }
        // Let the second caller enter checkExistingToken() on MainActor while
        // the first refresh is still suspended in flight.
        await Task.yield()
        await Task.yield()
        XCTAssertFalse(secondSignedIn, "second caller must wait for the in-flight refresh")

        await endpoint.releaseFirstRequest()
        await first.value
        await second.value

        let requests = await endpoint.refreshRequests
        let revoked = await endpoint.revoked
        XCTAssertEqual(requests, ["refresh-1"])
        XCTAssertFalse(revoked)
        XCTAssertTrue(firstSignedIn)
        XCTAssertTrue(secondSignedIn)
        XCTAssertTrue(auth.isAuthenticated)
        XCTAssertEqual(auth.accessToken, "fresh-access")
        XCTAssertNotNil(auth.signIn)
        XCTAssertNil(auth.error)
        XCTAssertFalse(auth.isLoading)

        let saved = try store.load()
        XCTAssertEqual(saved?.accessToken, "fresh-access")
        XCTAssertEqual(saved?.refreshToken, "refresh-2")
    }

    func testConcurrentCheckExistingToken_failureSharesOneRefreshAndClearsSession() async throws {
        let store = InMemoryTokenStore()
        try store.save(TokenInfo(
            accessToken: "expired-access",
            refreshToken: "refresh-1",
            expiresAt: Date(timeIntervalSinceNow: -60)
        ))
        let endpoint = RotatingTokenEndpoint(
            initialRefreshToken: "different-token",
            rotatedRefreshToken: "unused",
            rotatedAccessToken: "unused",
            holdFirstRequest: true
        )
        let auth = AuthViewModel(
            environment: .production,
            tokenStore: store,
            session: endpoint
        )

        let first = Task { @MainActor in
            await auth.checkExistingToken()
        }
        await endpoint.waitForFirstRequest()

        let second = Task { @MainActor in
            await auth.checkExistingToken()
        }
        await Task.yield()
        await Task.yield()

        await endpoint.releaseFirstRequest()
        await first.value
        await second.value

        let requests = await endpoint.refreshRequests
        XCTAssertEqual(requests, ["refresh-1"])
        XCTAssertFalse(auth.isAuthenticated)
        XCTAssertNil(auth.accessToken)
        XCTAssertNil(auth.signIn)
        XCTAssertFalse(auth.isLoading)
        XCTAssertEqual(auth.error, "Your session expired. Please sign in again.")
        XCTAssertNil(try store.load())
    }

    func testCheckExistingToken_afterSignInDoesNotRefreshAgain() async throws {
        let store = InMemoryTokenStore()
        try store.save(TokenInfo(
            accessToken: "expired-access",
            refreshToken: "refresh-1",
            expiresAt: Date(timeIntervalSinceNow: -60)
        ))
        let endpoint = RotatingTokenEndpoint(
            initialRefreshToken: "refresh-1",
            rotatedRefreshToken: "refresh-2",
            rotatedAccessToken: "fresh-access"
        )
        let auth = AuthViewModel(
            environment: .production,
            tokenStore: store,
            session: endpoint
        )

        await auth.checkExistingToken()
        await auth.checkExistingToken()

        let requests = await endpoint.refreshRequests
        XCTAssertEqual(requests, ["refresh-1"])
        XCTAssertTrue(auth.isAuthenticated)
        XCTAssertEqual(auth.accessToken, "fresh-access")
    }

    func testSignOutDuringInFlightRefresh_doesNotReAuthenticate() async throws {
        let store = InMemoryTokenStore()
        try store.save(TokenInfo(
            accessToken: "expired-access",
            refreshToken: "refresh-1",
            expiresAt: Date(timeIntervalSinceNow: -60)
        ))
        let endpoint = RotatingTokenEndpoint(
            initialRefreshToken: "refresh-1",
            rotatedRefreshToken: "refresh-2",
            rotatedAccessToken: "fresh-access",
            holdFirstRequest: true
        )
        let auth = AuthViewModel(
            environment: .production,
            tokenStore: store,
            session: endpoint
        )

        let check = Task { @MainActor in
            await auth.checkExistingToken()
        }
        await endpoint.waitForFirstRequest()

        auth.signOut()
        await endpoint.releaseFirstRequest()
        await check.value

        XCTAssertFalse(auth.isAuthenticated)
        XCTAssertNil(auth.accessToken)
        XCTAssertNil(auth.signIn)
        XCTAssertFalse(auth.isLoading)
        XCTAssertNil(auth.error)
        XCTAssertNil(try store.load())
    }
}

/// Models an OIDC token endpoint with single-use rotating refresh tokens:
/// presenting a refresh token once rotates it; presenting it again revokes the
/// grant and fails with 400 invalid_grant, matching IDP_REFRESH_REUSE_REVOKES.
private actor RotatingTokenEndpoint: HTTPSession {
    private var activeRefreshToken: String?
    private let rotatedRefreshToken: String
    private let rotatedAccessToken: String
    private var holdFirstRequest: Bool
    private var firstRequestArrived: CheckedContinuation<Void, Never>?
    private var firstRequestRelease: CheckedContinuation<Void, Never>?

    private(set) var refreshRequests: [String] = []
    private(set) var revoked = false

    init(
        initialRefreshToken: String,
        rotatedRefreshToken: String,
        rotatedAccessToken: String,
        holdFirstRequest: Bool = false
    ) {
        self.activeRefreshToken = initialRefreshToken
        self.rotatedRefreshToken = rotatedRefreshToken
        self.rotatedAccessToken = rotatedAccessToken
        self.holdFirstRequest = holdFirstRequest
    }

    func waitForFirstRequest() async {
        if !refreshRequests.isEmpty { return }
        await withCheckedContinuation { continuation in
            firstRequestArrived = continuation
        }
    }

    func releaseFirstRequest() {
        holdFirstRequest = false
        firstRequestRelease?.resume()
        firstRequestRelease = nil
    }

    func data(for request: URLRequest) async throws -> (Data, URLResponse) {
        let url = request.url!
        if url.path.hasSuffix("/api/oauth/revoke") {
            return (Data(), HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!)
        }
        guard url.path.hasSuffix("/api/oauth/token") else {
            throw URLError(.badURL)
        }

        let body = String(data: request.httpBody ?? Data(), encoding: .utf8) ?? ""
        let form = URLComponents(string: "https://form.invalid/?\(body)")
        let values = Dictionary(
            uniqueKeysWithValues: (form?.queryItems ?? []).map { ($0.name, $0.value ?? "") }
        )
        let presented = values["refresh_token"] ?? ""
        let isFirst = refreshRequests.isEmpty
        refreshRequests.append(presented)

        if isFirst {
            firstRequestArrived?.resume()
            firstRequestArrived = nil
        }

        // Rotate immediately on the first valid presentation, before releasing
        // the response, so a concurrent replay is rejected just like the IdP.
        let answer: (Data, Int)
        if !revoked, presented == activeRefreshToken {
            activeRefreshToken = rotatedRefreshToken
            let json = #"{"access_token":"\#(rotatedAccessToken)","refresh_token":"\#(rotatedRefreshToken)","expires_in":3600,"token_type":"Bearer"}"#
            answer = (Data(json.utf8), 200)
        } else {
            revoked = true
            activeRefreshToken = nil
            answer = (Data(#"{"error":"invalid_grant"}"#.utf8), 400)
        }

        if isFirst && holdFirstRequest {
            await withCheckedContinuation { continuation in
                firstRequestRelease = continuation
            }
        }

        let response = HTTPURLResponse(
            url: url,
            statusCode: answer.1,
            httpVersion: nil,
            headerFields: nil
        )!
        return (answer.0, response)
    }
}
