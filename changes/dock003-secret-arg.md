- **DOCK003 extended to secret-named build ARGs (fixes #1134)** — an
  `ARG` naming a secret with no default (`ARG NPM_TOKEN`,
  `ARG API_KEY`, `ARG *_PASSWORD` / `*_SECRET` / `*_TOKEN`) now fires
  DOCK003, since the `--build-arg` value is recorded in the image
  history; the fix text points at BuildKit secret mounts
  (`--mount=type=secret`). Non-secret ARGs, commented-out lines and
  secret-mount consumption stay silent, and baked-in ENV/ARG values
  fire exactly as before. Covered by the Dockerfile fixtures and a
  new `TestDock003SecretArg` selftest class.
