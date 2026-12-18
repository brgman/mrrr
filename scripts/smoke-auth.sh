#!/usr/bin/env bash
# Smoke test of the authentication API against a RUNNING server.
#
#   terminal 1:  make backend-run
#   terminal 2:  bash scripts/smoke-auth.sh
#
# It creates a fresh account each time (random email), so it can be run again
# and again. It stops at the first failure and prints what went wrong.
set -euo pipefail

ENGINE="${ENGINE:-podman}"           # container tool: podman (42 school) or docker
ADDR="${GRPC_ADDR:-127.0.0.1:50051}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

EMAIL="smoke-$(date +%s)-${RANDOM}@example.com"
UNKNOWN="nobody-$(date +%s)-${RANDOM}@example.com"
PASSWORD="correct horse battery"
NEW_PASSWORD="my new long password"

CONTAINER="$("$ENGINE" ps -q --filter name=backend | head -n 1)"
if [ -z "$CONTAINER" ]; then
  echo "No running container with 'backend' in its name. Start: make backend-run" >&2
  exit 1
fi

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok   - $*"; }

# Calls the API through grpcurl (itself run in a container: nothing to install).
grpc() {
  "$ENGINE" run --rm --network host -v "$ROOT/proto:/proto:ro,z" \
    docker.io/fullstorydev/grpcurl:v1.9.3 -plaintext \
    -import-path /proto -proto musicroom/v1/auth.proto -proto musicroom/v1/user.proto \
    -H x-platform:cli -H x-device:smoke-test -H x-app-version:dev "$@"
}

# expect_ok "name" <grpc args>: the call must succeed. Output in $OUT.
OUT=""
expect_ok() {
  local name="$1"; shift
  OUT="$(grpc "$@" 2>&1)" || fail "$name: $OUT"
  pass "$name"
}

# expect_code "name" CODE <grpc args>: the call must fail with this gRPC code.
expect_code() {
  local name="$1" code="$2"; shift 2
  local out
  if out="$(grpc "$@" 2>&1)"; then fail "$name: expected $code, but the call succeeded"; fi
  grep -q "Code: $code" <<<"$out" || fail "$name: expected $code, got: $out"
  pass "$name"
}

# Server log without colours.
server_log() { "$ENGINE" logs "$CONTAINER" 2>&1 | sed 's/\x1b\[[0-9;]*m//g'; }

# Last token of this kind ("VerifyEmail" or "ResetPassword") sent to this email.
# The development mailer writes it in the server log.
tok() {
  sleep 1 # let the log line reach the container log
  local token
  token="$(server_log | grep "kind=$1" | grep "to=$2" | tail -n 1 \
    | grep -o 'token=[0-9a-f]*' | cut -d= -f2 || true)"
  [ "${#token}" -eq 64 ] || fail "no valid $1 token in the server log for $2"
  printf '%s' "$token"
}

echo "== account: $EMAIL"
expect_ok   "register" -d "{\"email\":\"$EMAIL\",\"password\":\"$PASSWORD\"}" "$ADDR" musicroom.v1.AuthService/Register
expect_code "register twice" AlreadyExists -d "{\"email\":\"$EMAIL\",\"password\":\"$PASSWORD\"}" "$ADDR" musicroom.v1.AuthService/Register
expect_code "weak password" InvalidArgument -d '{"email":"weak@example.com","password":"short"}' "$ADDR" musicroom.v1.AuthService/Register
expect_code "wrong password" Unauthenticated -d "{\"email\":\"$EMAIL\",\"password\":\"wrong password!!\"}" "$ADDR" musicroom.v1.AuthService/Login
expect_ok   "login" -d "{\"email\":\"$EMAIL\",\"password\":\"$PASSWORD\"}" "$ADDR" musicroom.v1.AuthService/Login
ACCESS="$(grep accessToken <<<"$OUT" | cut -d'"' -f4)"
[ -n "$ACCESS" ] || fail "no accessToken in the login answer"

echo "== interceptor"
expect_code "Me without token" Unauthenticated -d '{}' "$ADDR" musicroom.v1.UserService/Me
expect_code "Me with a fake token" Unauthenticated -H "authorization: Bearer fake" -d '{}' "$ADDR" musicroom.v1.UserService/Me
expect_ok   "Me with the token" -H "authorization: Bearer $ACCESS" -d '{}' "$ADDR" musicroom.v1.UserService/Me
grep -q "$EMAIL" <<<"$OUT" || fail "Me does not return the account email"
if grep -q emailVerified <<<"$OUT"; then fail "email should not be verified yet"; fi

echo "== email validation"
VERIFY="$(tok VerifyEmail "$EMAIL")"
expect_ok   "verify email" -d "{\"token\":\"$VERIFY\"}" "$ADDR" musicroom.v1.AuthService/VerifyEmail
expect_ok   "Me after validation" -H "authorization: Bearer $ACCESS" -d '{}' "$ADDR" musicroom.v1.UserService/Me
grep -q '"emailVerified": true' <<<"$OUT" || fail "emailVerified should be true"
expect_code "verify twice" InvalidArgument -d "{\"token\":\"$VERIFY\"}" "$ADDR" musicroom.v1.AuthService/VerifyEmail

echo "== password reset"
expect_ok   "reset request, unknown email" -d "{\"email\":\"$UNKNOWN\"}" "$ADDR" musicroom.v1.AuthService/RequestPasswordReset
sleep 1
UNKNOWN_MAILS="$(server_log | grep -c "to=$UNKNOWN" || true)"
[ "$UNKNOWN_MAILS" = "0" ] || fail "an email was 'sent' to an unknown account"
pass "no email for the unknown account"
expect_ok   "reset request" -d "{\"email\":\"$EMAIL\"}" "$ADDR" musicroom.v1.AuthService/RequestPasswordReset
RESET="$(tok ResetPassword "$EMAIL")"
expect_code "reset with a weak password" InvalidArgument -d "{\"token\":\"$RESET\",\"newPassword\":\"short\"}" "$ADDR" musicroom.v1.AuthService/ResetPassword
expect_ok   "reset" -d "{\"token\":\"$RESET\",\"newPassword\":\"$NEW_PASSWORD\"}" "$ADDR" musicroom.v1.AuthService/ResetPassword
expect_code "reset twice" InvalidArgument -d "{\"token\":\"$RESET\",\"newPassword\":\"another long password\"}" "$ADDR" musicroom.v1.AuthService/ResetPassword
expect_code "old password refused" Unauthenticated -d "{\"email\":\"$EMAIL\",\"password\":\"$PASSWORD\"}" "$ADDR" musicroom.v1.AuthService/Login
expect_ok   "new password accepted" -d "{\"email\":\"$EMAIL\",\"password\":\"$NEW_PASSWORD\"}" "$ADDR" musicroom.v1.AuthService/Login

echo "ALL CHECKS PASSED"