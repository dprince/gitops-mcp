# syntax=docker/dockerfile:1

ARG GOLANG_BUILDER=registry.access.redhat.com/ubi10/go-toolset:1.26
ARG BASE_IMAGE=registry.access.redhat.com/ubi10/ubi-minimal:latest

FROM $GOLANG_BUILDER AS builder

# Arguments required by OSBS / Konflux / Cachito build systems
ARG CACHITO_ENV_FILE=/remote-source/cachito.env
ARG REMOTE_SOURCE=.
ARG REMOTE_SOURCE_DIR=/remote-source
ARG REMOTE_SOURCE_SUBDIR=
ARG DEST_ROOT=/dest-root

ARG GO_BUILD_EXTRA_ARGS="-tags strictfipsruntime -trimpath -buildvcs=false"
ARG GO_BUILD_EXTRA_ENV_ARGS="CGO_ENABLED=1 GO111MODULE=on"

COPY $REMOTE_SOURCE $REMOTE_SOURCE_DIR
WORKDIR $REMOTE_SOURCE_DIR/$REMOTE_SOURCE_SUBDIR

USER root
RUN mkdir -p ${DEST_ROOT}/

RUN rm -f go.work go.work.sum

RUN if [ ! -f $CACHITO_ENV_FILE ]; then go mod download ; fi

RUN if [ -f $CACHITO_ENV_FILE ] ; then source $CACHITO_ENV_FILE ; fi ; \
    env ${GO_BUILD_EXTRA_ENV_ARGS} go build ${GO_BUILD_EXTRA_ARGS} -ldflags="-s -w" -o ${DEST_ROOT}/gitops-mcp ./cmd/gitops-mcp

FROM $BASE_IMAGE

ARG DEST_ROOT=/dest-root
ARG USER_ID=65532

LABEL com.redhat.component="gitops-mcp-container" \
      name="openstack-k8s-operators/gitops-mcp" \
      summary="Policy-enforcing GitOps MCP server for OpenStackAssistant" \
      description="Dedicated Streamable HTTP MCP server for proposing policy-validated RHOSO GitOps PRs and branches"

# Install minimal runtime dependencies required by hardened Git transport (HTTPS + SSH + Ed25519 signing)
RUN microdnf install -y --nodocs git-core openssh-clients ca-certificates && \
    microdnf clean all && \
    rm -rf /var/cache/yum /var/cache/dnf

ENV USER_UID=$USER_ID \
    HOME=/tmp \
    TMPDIR=/tmp

WORKDIR /
COPY --from=builder ${DEST_ROOT}/gitops-mcp /gitops-mcp

USER 65532:65532
EXPOSE 8443

ENTRYPOINT ["/gitops-mcp"]
