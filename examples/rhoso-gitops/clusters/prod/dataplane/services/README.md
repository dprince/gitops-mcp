# Administrator-Only OpenStackDataPlaneService Directory

`OpenStackDataPlaneService` resources define the Ansible playbooks and container
images executed on EDPM compute/network nodes with SSH privileges (security
finding C2).

**Governance rule:**
- `openstack-gitops-mcp` NEVER proposes changes under `dataplane/services/`.
- All custom `OpenStackDataPlaneService` manifests MUST be authored and reviewed
  directly by Platform + Security administrators via `CODEOWNERS`.
