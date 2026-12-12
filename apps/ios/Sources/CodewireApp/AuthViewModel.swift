import Foundation
import CodewireKit
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
#if canImport(SwiftUI)
import SwiftUI
#else
/// Minimal stand-ins so AuthViewModel builds and runs unit tests on Linux
/// hosts where SwiftUI and Combine are unavailable.
protocol ObservableObject: AnyObject {}

@propertyWrapper
struct Published<Value> {
    var wrappedValue: Value
    init(wrappedValue: Value) { self.wrappedValue = wrappedValue }
}
#endif
#if canImport(AuthenticationServices) && canImport(UIKit)
import AuthenticationServices
import UIKit
#endif

@MainActor
final class AuthViewModel: ObservableObject {
    @Published var isAuthenticated = false
    @Published var accessToken: String?
    /// The signed-in session every request takes its bearer from; it renews
    /// the access token while the app is open.
    @Published private(set) var signIn: SignIn?
    @Published var error: String?
    @Published var isLoading = false

    @Published private(set) var environment: CodewireEndpoint
    private(set) var baseURL: URL
    private(set) var client: CodewireClient
    private var tokenStore: TokenStore
    private let session: HTTPSession
    private var refreshTask: Task<Void, Never>?
    private var refreshGeneration: UInt64 = 0

    #if DEBUG
    private static let environmentPreferenceKey = "codewire.ios.debug.endpoint"
    #endif

    #if canImport(AuthenticationServices) && canImport(UIKit)
    private var authenticationSession: ASWebAuthenticationSession?
    private var presentationContextProvider: AuthorizationPresentationContext?
    #endif

    init(
        environment: CodewireEndpoint? = nil,
        tokenStore: TokenStore? = nil,
        session: HTTPSession = URLSession.shared
    ) {
        #if DEBUG
        let selected = environment ?? Self.selectedDebugEnvironment()
        #else
        _ = environment
        let selected = CodewireEndpoint.production
        #endif
        self.environment = selected
        self.baseURL = selected.baseURL
        self.session = session
        self.tokenStore = tokenStore ?? Self.defaultTokenStore(for: selected)
        self.client = CodewireClient(baseURL: selected.baseURL, session: session)
    }

    private static func defaultTokenStore(for environment: CodewireEndpoint) -> TokenStore {
        #if canImport(Security)
        KeychainTokenStore(account: environment.keychainAccount)
        #else
        InMemoryTokenStore()
        #endif
    }

    #if DEBUG
    func selectEnvironment(_ environment: CodewireEndpoint) {
        guard environment != self.environment, !isLoading else { return }

        Self.saveDebugEnvironment(environment)
        self.environment = environment
        baseURL = environment.baseURL
        client = CodewireClient(baseURL: environment.baseURL, session: session)
        tokenStore = Self.defaultTokenStore(for: environment)
        accessToken = nil
        signIn = nil
        isAuthenticated = false
        error = nil
        Task { await checkExistingToken() }
    }

    private static func selectedDebugEnvironment() -> CodewireEndpoint {
        guard let rawValue = UserDefaults.standard.string(forKey: environmentPreferenceKey),
              let environment = CodewireEndpoint(rawValue: rawValue)
        else {
            return .development
        }
        return environment
    }

    private static func saveDebugEnvironment(_ environment: CodewireEndpoint) {
        UserDefaults.standard.set(environment.rawValue, forKey: environmentPreferenceKey)
    }
    #endif

    func checkExistingToken() async {
        if let refreshTask {
            await refreshTask.value
            return
        }
        guard !isLoading, !isAuthenticated else { return }

        do {
            guard let stored = try tokenStore.load() else { return }
            guard stored.expiresAt <= Date() else {
                completeLogin(stored)
                return
            }
            guard let refreshToken = stored.refreshToken, !refreshToken.isEmpty else {
                try tokenStore.delete()
                return
            }

            isLoading = true
            refreshGeneration &+= 1
            let generation = refreshGeneration
            let baseURL = baseURL
            let session = session
            let tokenStore = tokenStore
            // Unstructured so cancelling one caller's view task does not drop a
            // rotated refresh token before it is saved or abort sibling waiters.
            let task = Task { @MainActor [weak self] in
                guard let self else { return }
                defer {
                    if self.refreshGeneration == generation {
                        self.isLoading = false
                        self.refreshTask = nil
                    }
                }
                do {
                    var refreshed = try await OIDCFlow.refresh(
                        baseURL: baseURL,
                        clientID: OIDCFlow.nativeClientID,
                        refreshToken: refreshToken,
                        session: session
                    )
                    guard !Task.isCancelled, self.refreshGeneration == generation else { return }
                    if refreshed.refreshToken == nil {
                        refreshed = TokenInfo(
                            accessToken: refreshed.accessToken,
                            refreshToken: refreshToken,
                            expiresAt: refreshed.expiresAt
                        )
                    }
                    try tokenStore.save(refreshed)
                    self.completeLogin(refreshed)
                } catch {
                    guard !Task.isCancelled, self.refreshGeneration == generation else { return }
                    do {
                        try tokenStore.delete()
                    } catch {
                        // The expired credential remains unusable in memory;
                        // surface the persistence failure without exposing it.
                    }
                    self.accessToken = nil
                    self.signIn = nil
                    self.isAuthenticated = false
                    self.error = "Your session expired. Please sign in again."
                }
            }
            refreshTask = task
            await task.value
        } catch {
            accessToken = nil
            signIn = nil
            isAuthenticated = false
            self.error = "Unable to read the saved session. Please sign in again."
        }
    }

    #if canImport(AuthenticationServices) && canImport(UIKit)
    func beginSignIn() {
        guard !isLoading else { return }
        error = nil
        isLoading = true

        let request = OIDCFlow.startNativeAuthorization(baseURL: baseURL)
        let provider = AuthorizationPresentationContext()
        let session = ASWebAuthenticationSession(
            url: request.url,
            callbackURLScheme: OIDCFlow.nativeCallbackScheme
        ) { [weak self] callbackURL, sessionError in
            Task { @MainActor in
                await self?.finishAuthorization(
                    callbackURL: callbackURL,
                    sessionError: sessionError,
                    request: request
                )
            }
        }
        session.presentationContextProvider = provider
        // Never reuse Safari's codewire.sh sign-in: after Sign Out the next
        // sign-in asks who you are, so a different account can sign in.
        session.prefersEphemeralWebBrowserSession = true
        presentationContextProvider = provider
        authenticationSession = session
        guard session.start() else {
            authenticationSession = nil
            presentationContextProvider = nil
            isLoading = false
            error = "Unable to start sign in. Please try again."
            return
        }
    }

    private func finishAuthorization(
        callbackURL: URL?,
        sessionError: Error?,
        request: OIDCFlow.AuthorizationRequest
    ) async {
        defer {
            authenticationSession = nil
            presentationContextProvider = nil
            isLoading = false
        }
        if let sessionError {
            if let sessionError = sessionError as? ASWebAuthenticationSessionError,
               sessionError.code == .canceledLogin {
                error = "Sign in was cancelled."
            } else {
                error = "Unable to complete sign in. Please try again."
            }
            return
        }
        guard let callbackURL else {
            error = "The sign-in response was invalid. Please try again."
            return
        }

        do {
            let code = try OIDCFlow.authorizationCode(
                from: callbackURL,
                expectedState: request.state
            )
            let token = try await OIDCFlow.exchangeNativeAuthorizationCode(
                baseURL: baseURL,
                code: code,
                verifier: request.verifier,
                session: session
            )
            try tokenStore.save(token)
            completeLogin(token)
        } catch let flowError as OAuthFlowError {
            error = flowError.localizedDescription
        } catch {
            self.error = "Unable to complete sign in. Please try again."
        }
    }
    #else
    func beginSignIn() {
        error = "System-browser sign in is unavailable on this device."
    }
    #endif

    func signOut() {
        let stored = try? tokenStore.load()
        do {
            try tokenStore.delete()
        } catch {
            self.error = "Unable to sign out. Please try again."
            return
        }
        refreshGeneration &+= 1
        refreshTask?.cancel()
        refreshTask = nil
        isLoading = false
        accessToken = nil
        signIn = nil
        isAuthenticated = false
        error = nil
        guard let stored else { return }

        // End the sign-in on the server as well, so a copy of either token
        // stops working. Best effort: this device has already forgotten it.
        let baseURL = baseURL
        let session = session
        Task.detached {
            if let refreshToken = stored.refreshToken, !refreshToken.isEmpty {
                try? await OIDCFlow.revoke(
                    baseURL: baseURL,
                    clientID: OIDCFlow.nativeClientID,
                    token: refreshToken,
                    tokenTypeHint: "refresh_token",
                    session: session
                )
            }
            try? await OIDCFlow.revoke(
                baseURL: baseURL,
                clientID: OIDCFlow.nativeClientID,
                token: stored.accessToken,
                tokenTypeHint: "access_token",
                session: session
            )
        }
    }

    private func completeLogin(_ token: TokenInfo) {
        let baseURL = baseURL
        let session = session
        signIn = SignIn(
            token: token,
            store: tokenStore,
            renew: { refreshToken in
                try await OIDCFlow.refresh(
                    baseURL: baseURL,
                    clientID: OIDCFlow.nativeClientID,
                    refreshToken: refreshToken,
                    session: session
                )
            },
            renewed: { [weak self] renewed in
                Task { @MainActor in self?.accessToken = renewed.accessToken }
            }
        )
        accessToken = token.accessToken
        isAuthenticated = true
        error = nil
    }
}

#if canImport(AuthenticationServices) && canImport(UIKit)
private final class AuthorizationPresentationContext: NSObject, ASWebAuthenticationPresentationContextProviding {
    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .first(where: { $0.activationState == .foregroundActive })?
            .windows
            .first(where: { $0.isKeyWindow })
        ?? ASPresentationAnchor()
    }
}
#endif
