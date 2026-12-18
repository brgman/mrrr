podman-compose down
podman ps -a --filter name=music-room --format '{{.ID}} {{.Names}} {{.Status}}'
podman ps -a --filter name=music-room --format '{{.ID}}' | xargs -r podman rm -f
podman ps -a --filter name=music-room      # doit etre vide / має бути порожньо

make db-up                                 # cree un conteneur db neuf
podman ps                                  # db doit etre "Up ... (healthy)"
make backend-run



podman run --rm --network host -v "$PWD/proto:/proto:ro,z" \
  docker.io/fullstorydev/grpcurl:v1.9.3 -plaintext \
  -import-path /proto -proto musicroom/v1/auth.proto \
  -H x-platform:cli -H x-device:laptop -H x-app-version:dev \
  -d '{"email":"alice@example.com","password":"correct horse battery"}' \
  127.0.0.1:50051 musicroom.v1.AuthService/Register






grpc() {
  podman run --rm --network host -v "$PWD/proto:/proto:ro,z" \
    docker.io/fullstorydev/grpcurl:v1.9.3 -plaintext \
    -import-path /proto -proto musicroom/v1/auth.proto \
    -H x-platform:cli -H x-device:laptop -H x-app-version:dev "$@"
}
grpc -d '{"email":"test1@example.com","password":"correct horse battery"}' 127.0.0.1:50051 musicroom.v1.AuthService/Register
grpc -d '{"email":"test1@example.com","password":"correct horse battery"}' 127.0.0.1:50051 musicroom.v1.AuthService/Login
grpc -d '{"email":"test1@example.com","password":"wrong password!!"}'     127.0.0.1:50051 musicroom.v1.AuthService/Login




















# bearer-token interceptor and UserService.Me

grpc() {
  podman run --rm --network host -v "$PWD/proto:/proto:ro,z" \
    docker.io/fullstorydev/grpcurl:v1.9.3 -plaintext \
    -import-path /proto -proto musicroom/v1/auth.proto -proto musicroom/v1/user.proto \
    -H x-platform:cli -H x-device:laptop -H x-app-version:dev "$@"
}
# 1. sans jeton: Code: Unauthenticated
grpc -d '{}' 127.0.0.1:50051 musicroom.v1.UserService/Me
# 2. avec un faux jeton: Unauthenticated
grpc -H 'authorization: Bearer faux' -d '{}' 127.0.0.1:50051 musicroom.v1.UserService/Me
# 3. login, puis Me avec le vrai jeton: renvoie userId, email, emailVerified false
TOKEN=$(grpc -d '{"email":"test1@example.com","password":"correct horse battery"}' 127.0.0.1:50051 musicroom.v1.AuthService/Login | grep accessToken | cut -d'"' -f4)
grpc -H "authorization: Bearer $TOKEN" -d '{}' 127.0.0.1:50051 musicroom.v1.UserService/Me


