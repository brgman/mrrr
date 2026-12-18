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









  