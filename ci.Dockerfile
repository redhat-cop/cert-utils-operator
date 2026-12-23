FROM registry.access.redhat.com/ubi8/ubi-minimal@sha256:3adf3f3aa98223b24cb6ace8095c592d8dd1c6fccb3032727935c8528317df4d
WORKDIR /
COPY bin/manager .
USER 65532:65532

ENTRYPOINT ["/manager"]
