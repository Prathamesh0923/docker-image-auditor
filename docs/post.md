Deleting a secret in a later Dockerfile step does not remove it from the image.

I built Docker Image Auditor, a small Python CLI that opens a `docker save` archive (classic or Docker 25+ OCI layout) and walks every layer. It reports the biggest layers, files and directories, package caches left behind, whether the container runs as root, setuid binaries, and secrets leaked through ENV, build ARGs recorded in history, inline RUN commands, or files like id_rsa and .env.

The interesting part was replaying layers the way the overlay filesystem does. Each layer can contain whiteout markers (`.wh.<name>` for a deleted path, `.wh..wh..opq` for a cleared directory). The tool applies them in order and keeps track of which layer each file came from. That gives two things: the real final filesystem, and a list of bytes still stored in an earlier layer after a later one deleted or overwrote them. A key copied in step 2 and removed in step 3 shows up as a HIGH finding: anyone who pulls the image can still extract it.

Standard library only. Secrets are masked in the output, and exit codes make it usable as a CI gate.

#Docker #DevSecOps #Python #ContainerSecurity #CICD
