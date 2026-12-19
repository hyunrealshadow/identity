# Kubernetes routing

Install the application with the [Identity Helm chart](../helm/identity/README.md).
Use an existing HTTPS entry point for public traffic.

## Existing Gateway API listener

1. Configure DNS and the Gateway's HTTPS certificate for the public Identity
   and Login hostnames, plus the Console hostname if it has its own.
2. Set `gatewayApi.enabled: true` and set `gatewayApi.parentRef.name` and
   `sectionName` to the existing Gateway and HTTPS listener. For a Gateway
   in another namespace, also set `gatewayApi.parentRef.namespace` and allow
   HTTPRoutes from the Helm release namespace on that listener.
3. Set the hostnames under `gatewayApi.identity`, `gatewayApi.login`, and
   optionally `gatewayApi.console`. Console inherits the Login hostnames by
   default. The chart creates the application HTTPRoutes.

## Existing Ingress or reverse proxy

1. Leave `gatewayApi.enabled: false`.
2. Configure the public HTTPS hosts and forward requests according to the
   [Helm routing table](../helm/identity/README.md#values-and-installation).
   Preserve the `/console` prefix and keep the workload and health listeners
   private.

For either entry point, match the upstream protocol to each workload's TLS
setting. Follow the [Helm transport settings](../helm/identity/README.md#values-and-installation)
for trusted forwarding headers and direct HTTP backchannel access. After the
Identity and Login workloads are ready, open `/install` on the Login hostname.
