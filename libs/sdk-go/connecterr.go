package codewire

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protowire"
)

// apiError aliases Error under a non-colliding name so typed error structs can
// embed *apiError, promote all exported *Error fields and Error() string, and
// still unwrap directly to *Error for errors.As.
type apiError = Error

// NotFoundError is returned when a requested resource (sandbox, file, or
// session) does not exist (HTTP 404 / Connect NotFound). It unwraps to [*Error].
type NotFoundError struct {
	*apiError
}

// Unwrap returns the underlying [*Error] so callers matching either
// [*NotFoundError] or [*Error] with [errors.As] succeed.
func (e *NotFoundError) Unwrap() error { return e.apiError }

// PermissionDeniedError is returned when the caller lacks permission for an
// operation (HTTP 403 / Connect PermissionDenied). It unwraps to [*Error].
type PermissionDeniedError struct {
	*apiError
}

// Unwrap returns the underlying [*Error].
func (e *PermissionDeniedError) Unwrap() error { return e.apiError }

// TimeoutError is returned when a request, readiness wait, or command times
// out (HTTP 504 / Connect DeadlineExceeded). It unwraps to [*Error] and, when
// triggered by a context deadline, [context.DeadlineExceeded].
type TimeoutError struct {
	*apiError
	cause error
}

// Unwrap returns the underlying [*Error] and optional deadline cause.
func (e *TimeoutError) Unwrap() []error {
	if e.cause != nil {
		return []error{e.apiError, e.cause}
	}
	return []error{e.apiError}
}

// CommandExitError is returned when a command exits with a non-zero exit code
// and checked execution is enabled. It unwraps to [*Error].
type CommandExitError struct {
	*apiError
	ExitCode int
	Stdout   string
	Stderr   string
	Command  []string
}

// Unwrap returns the underlying [*Error].
func (e *CommandExitError) Unwrap() error { return e.apiError }

func newCommandExitError(exitCode int, stdout, stderr string, command []string) *CommandExitError {
	summary := strings.TrimSpace(stderr)
	if summary == "" {
		summary = strings.TrimSpace(stdout)
	}
	detail := fmt.Sprintf("command exited with status %d", exitCode)
	if summary != "" {
		detail = fmt.Sprintf("command exited with status %d: %s", exitCode, summary)
	}
	return &CommandExitError{
		apiError: &Error{
			StatusCode: 0,
			Detail:     detail,
			Reason:     "COMMAND_EXIT_NON_ZERO",
		},
		ExitCode: exitCode,
		Stdout:   stdout,
		Stderr:   stderr,
		Command:  append([]string(nil), command...),
	}
}

func newTimeoutError(detail string, cause error) *TimeoutError {
	return &TimeoutError{
		apiError: &Error{
			StatusCode: http.StatusGatewayTimeout,
			Detail:     detail,
			Reason:     "TIMEOUT",
		},
		cause: cause,
	}
}

func connectSDKError(err error) error {
	if err == nil {
		return nil
	}
	if refusal := settingsError(err); refusal != nil {
		return refusal
	}

	var connectError *connect.Error
	if !errors.As(err, &connectError) {
		if errors.Is(err, context.DeadlineExceeded) {
			return newTimeoutError(err.Error(), err)
		}
		return fmt.Errorf("codewire: request: %w", err)
	}

	sdkError := &Error{
		StatusCode: connectStatusCode(connectError.Code()),
		Detail:     connectError.Message(),
		RequestID:  connectError.Meta().Get("X-Request-Id"),
	}
	for _, detail := range connectError.Details() {
		switch detail.Type() {
		case "google.rpc.ErrorInfo":
			reason, requestID := errorInfoFields(detail.Bytes())
			sdkError.Reason = reason
			if requestID != "" {
				sdkError.RequestID = requestID
			}
		case "google.rpc.BadRequest":
			sdkError.violations = append(sdkError.violations, fieldViolationsFromBadRequest(detail.Bytes())...)
		}
	}
	switch connectError.Code() {
	case connect.CodeNotFound:
		return &NotFoundError{apiError: sdkError}
	case connect.CodePermissionDenied:
		return &PermissionDeniedError{apiError: sdkError}
	case connect.CodeDeadlineExceeded:
		var cause error
		if errors.Is(err, context.DeadlineExceeded) {
			cause = context.DeadlineExceeded
		}
		return &TimeoutError{apiError: sdkError, cause: cause}
	default:
		return sdkError
	}
}

func connectStatusCode(code connect.Code) int {
	switch code {
	case connect.CodeCanceled:
		return 499
	case connect.CodeInvalidArgument, connect.CodeFailedPrecondition, connect.CodeOutOfRange:
		return http.StatusBadRequest
	case connect.CodeDeadlineExceeded:
		return http.StatusGatewayTimeout
	case connect.CodeNotFound:
		return http.StatusNotFound
	case connect.CodeAlreadyExists, connect.CodeAborted:
		return http.StatusConflict
	case connect.CodePermissionDenied:
		return http.StatusForbidden
	case connect.CodeResourceExhausted:
		return http.StatusTooManyRequests
	case connect.CodeUnimplemented:
		return http.StatusNotImplemented
	case connect.CodeUnavailable:
		return http.StatusServiceUnavailable
	case connect.CodeUnauthenticated:
		return http.StatusUnauthorized
	case connect.CodeUnknown, connect.CodeInternal, connect.CodeDataLoss:
		return http.StatusInternalServerError
	default:
		return http.StatusInternalServerError
	}
}

// errorInfoFields reads a google.rpc.ErrorInfo's reason and its
// request_id metadata entry.
func errorInfoFields(message []byte) (reason, requestID string) {
	for len(message) > 0 {
		number, kind, length := protowire.ConsumeTag(message)
		if length < 0 {
			return reason, requestID
		}
		message = message[length:]
		if (number == 1 || number == 3) && kind == protowire.BytesType {
			entry, consumed := protowire.ConsumeBytes(message)
			if consumed < 0 {
				return reason, requestID
			}
			if number == 1 {
				reason = string(entry)
			} else if key, value, ok := stringMapEntry(entry); ok && key == "request_id" {
				requestID = value
			}
			message = message[consumed:]
			continue
		}
		consumed := protowire.ConsumeFieldValue(number, kind, message)
		if consumed < 0 {
			return reason, requestID
		}
		message = message[consumed:]
	}
	return reason, requestID
}

func fieldViolationsFromBadRequest(message []byte) []FieldViolation {
	var violations []FieldViolation
	for len(message) > 0 {
		number, kind, length := protowire.ConsumeTag(message)
		if length < 0 {
			return violations
		}
		message = message[length:]
		if number == 1 && kind == protowire.BytesType {
			encoded, consumed := protowire.ConsumeBytes(message)
			if consumed < 0 {
				return violations
			}
			violation := fieldViolationFromProto(encoded)
			if violation.Field != "" || violation.Message != "" {
				violations = append(violations, violation)
			}
			message = message[consumed:]
			continue
		}
		consumed := protowire.ConsumeFieldValue(number, kind, message)
		if consumed < 0 {
			return violations
		}
		message = message[consumed:]
	}
	return violations
}

func fieldViolationFromProto(message []byte) FieldViolation {
	var violation FieldViolation
	for len(message) > 0 {
		number, kind, length := protowire.ConsumeTag(message)
		if length < 0 {
			return violation
		}
		message = message[length:]
		if kind == protowire.BytesType {
			value, consumed := protowire.ConsumeString(message)
			if consumed < 0 {
				return violation
			}
			switch number {
			case 1:
				violation.Field = value
			case 2:
				violation.Message = value
			}
			message = message[consumed:]
			continue
		}
		consumed := protowire.ConsumeFieldValue(number, kind, message)
		if consumed < 0 {
			return violation
		}
		message = message[consumed:]
	}
	return violation
}

func stringMapEntry(message []byte) (string, string, bool) {
	var key, value string
	var haveKey, haveValue bool
	for len(message) > 0 {
		number, kind, length := protowire.ConsumeTag(message)
		if length < 0 {
			return "", "", false
		}
		message = message[length:]
		if kind == protowire.BytesType {
			part, consumed := protowire.ConsumeString(message)
			if consumed < 0 {
				return "", "", false
			}
			switch number {
			case 1:
				key, haveKey = part, true
			case 2:
				value, haveValue = part, true
			}
			message = message[consumed:]
			continue
		}
		consumed := protowire.ConsumeFieldValue(number, kind, message)
		if consumed < 0 {
			return "", "", false
		}
		message = message[consumed:]
	}
	return key, value, haveKey && haveValue
}
