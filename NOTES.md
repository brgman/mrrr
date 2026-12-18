podman-compose down
podman ps -a --filter name=music-room --format '{{.ID}} {{.Names}} {{.Status}}'
podman ps -a --filter name=music-room --format '{{.ID}}' | xargs -r podman rm -f
podman ps -a --filter name=music-room      # doit etre vide / має бути порожньо

make db-up                                 # cree un conteneur db neuf
podman ps                                  # db doit etre "Up ... (healthy)"
make backend-run