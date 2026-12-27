import type { CloudProvider } from './api'

/** What each cloud's form asks for and calls things. The server holds the
 *  same defaults (app/fleets) and validates; this is for the labels. */
export interface ProviderForm {
  name: string
  region: string
  instanceType: string
  /** Label of the access key id / client id box, or null: none. */
  idLabel: string | null
  secretLabel: string
  secretMultiline?: boolean
  /** What one address is called, for quota messages. */
  ipNoun: string
  /** Which optional overrides the server accepts. */
  image: string
  subnet: string
  firewall: string | null
  key: string | null
  /** The least the credential needs; docs/cloud-permissions.md has the detail. */
  permissions: string
}

export const PROVIDER_FORMS: Record<CloudProvider, ProviderForm> = {
  aws: {
    name: 'AWS', region: 'us-east-1', instanceType: 't3.small',
    idLabel: 'Access key ID', secretLabel: 'Secret access key', ipNoun: 'Elastic IP',
    image: 'AMI ID (optional)', subnet: 'Subnet ID (optional)',
    firewall: 'Security group ID (optional)', key: 'Key pair name (optional)',
    permissions: '',   // the IAM policy, shown from CLOUD_IAM_POLICY
  },
  digitalocean: {
    name: 'DigitalOcean', region: 'nyc3', instanceType: 's-2vcpu-2gb',
    idLabel: null, secretLabel: 'API token', ipNoun: 'reserved IP',
    image: 'Image slug or ID (optional)', subnet: 'VPC UUID (optional)',
    firewall: null, key: 'SSH key fingerprint (optional)',
    permissions: `Custom-scoped API token:
  account:read, regions:read, sizes:read, actions:read
  droplet:create, droplet:read, droplet:delete
  reserved_ip:create, reserved_ip:read, reserved_ip:update, reserved_ip:delete
  firewall:create, firewall:read, firewall:update
  project:create, project:read, tag:create, tag:read
  image:read, vpc:read, ssh_key:read
For IPv6: nothing more`,
  },
  gcp: {
    name: 'Google Cloud', region: 'us-central1', instanceType: 'e2-medium',
    idLabel: null, secretLabel: 'Service account key (JSON)', secretMultiline: true,
    ipNoun: 'external IP',
    image: 'Image path (optional)', subnet: 'Subnetwork path (optional)',
    firewall: 'Extra network tag (optional)', key: null,
    permissions: `Custom role for the service account:
  compute.instances.create/get/delete/setLabels/setTags/setMetadata
  compute.instances.addAccessConfig/deleteAccessConfig
  compute.disks.create/setLabels, compute.images.useReadOnly
  compute.networks.create/get/updatePolicy
  compute.subnetworks.get/use/useExternalIp
  compute.firewalls.create/get/update
  compute.projects.get, compute.regions.get/list, compute.machineTypes.list
  compute.zoneOperations.get, compute.globalOperations.get
For IPv6, also:
  compute.subnetworks.create, compute.regionOperations.get`,
  },
  azure: {
    name: 'Azure', region: 'eastus', instanceType: 'Standard_B2s',
    idLabel: 'Client (application) ID', secretLabel: 'Client secret', ipNoun: 'public IP',
    image: 'Image publisher:offer:sku:version (optional)',
    subnet: 'Subnet resource ID (optional)',
    firewall: 'Security group resource ID (optional)', key: null,
    permissions: `Custom role for the app registration, at subscription scope:
  Microsoft.Resources/subscriptions/read, .../locations/read
  Microsoft.Resources/subscriptions/resourceGroups/read, write
  Microsoft.Compute/virtualMachines/read, write, delete
  Microsoft.Compute/disks/read, write, delete
  Microsoft.Compute/locations/usages/read, vmSizes/read, operations/read
  Microsoft.Network/virtualNetworks/read, write, subnets/join/action
  Microsoft.Network/networkSecurityGroups/read, write, join/action
  Microsoft.Network/networkInterfaces/read, write, delete, join/action
  Microsoft.Network/publicIPAddresses/read, write, delete, join/action
  Microsoft.Network/locations/usages/read, operations/read
For IPv6 on a subnet of your own, also:
  Microsoft.Network/virtualNetworks/subnets/read`,
  },
}

export const PROVIDERS = Object.keys(PROVIDER_FORMS) as CloudProvider[]

export const providerName = (p: string | null | undefined) =>
  PROVIDER_FORMS[(p ?? 'aws') as CloudProvider]?.name ?? String(p)
