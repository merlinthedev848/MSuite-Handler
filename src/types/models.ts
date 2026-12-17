import { Request } from 'express';

export type AdminRole = 'superadmin' | 'ops' | 'readonly' | 'technician' | string;

export interface AuthenticatedAdmin {
  id: number;
  username: string;
  displayName: string;
  role: string;
  permissions: string[];
}

export interface AdminRequest extends Request {
  adminUser?: AuthenticatedAdmin;
}

export interface ServerConfigRow {
  id: number;
  pbx_server: string;
  pbx_port: number;
  pbx_transport: string;
  data_handler_url: string;
  license_key: string | null;
  api_key: string | null;
  brand_name: string;
  primary_color: string;
  accent_color: string;
  logo_url: string;
  auto_adopt_enabled?: number;
  auto_sync_enabled?: number;
  auto_sync_interval_mins?: number;
  last_sync_at?: string | null;
  last_sync_status?: string | null;
  webhook_crm_url?: string | null;
  webhook_crm_secret?: string | null;
  pbx_type?: string;
  api_host?: string;
  api_port?: number;
  api_protocol?: string;
  api_path?: string;
  api_user?: string;
  api_secret?: string;
  verify_ssl?: number;
  smtp_host?: string;
  smtp_port?: number;
  smtp_secure?: number;
  smtp_user?: string;
  smtp_pass?: string;
  smtp_from?: string;
  support_email?: string;
  updated_at?: string;
}

export interface PbxInstanceRow {
  id: string;
  name: string;
  host: string;
  sip_port: number;
  sip_transport: string;
  pbx_type: string;
  api_host?: string;
  api_port?: number;
  api_protocol?: string;
  api_path?: string;
  api_user?: string;
  api_secret?: string;
  verify_ssl?: number;
  is_active: number;
  is_default: number;
  auto_sync_enabled: number;
  auto_sync_interval_mins?: number;
  last_sync_at?: string | null;
  last_sync_status?: string | null;
  last_ping_status?: string | null;
  last_ping_rtt?: string | null;
  last_ping_at?: string | null;
  timezone?: string | null;
  dial_plan?: string | null;
  created_at?: string;
  updated_at?: string;
  extension_count?: number;
}

export interface ExtensionRow {
  extension: string;
  sip_username: string;
  sip_password: string;
  display_name: string;
  email?: string;
  pbx_id?: string;
  is_active: number;
  last_registered_at?: string | null;
  last_ip?: string | null;
  user_agent?: string | null;
  created_at?: string;
}

export interface SoftphonePinRow {
  code: string;
  extension: string;
  claimed: number;
  expires_at: string | null;
  code_enc?: string | null;
  created_at?: string;
}

export type UserLicenseStatus = 'active' | 'suspended' | 'revoked' | 'expired';

export interface UserLicenseRow {
  id: number;
  license_key: string;
  extension: string;
  status: UserLicenseStatus | string;
  plan: string;
  max_devices: number;
  active_devices: number;
  expires_at: string | null;
  assigned_by: string | null;
  notes: string | null;
  last_verified_at: string | null;
  created_at?: string;
  updated_at?: string;
}

export interface PhysicalHandsetRow {
  mac_address: string;
  brand: string;
  model: string;
  extension: string;
  line_label?: string | null;
  blf_keys_json?: string | null;
  custom_config?: string | null;
  line_count?: number | null;
  provision_log?: string | null;
  ip_address?: string | null;
  user_agent?: string | null;
  firmware_version?: string | null;
  last_provisioned_at?: string | null;
  created_at?: string;
}

export interface HandsetWithExtensionRow extends PhysicalHandsetRow {
  sip_username: string;
  sip_password: string;
  display_name: string;
  is_active: number;
}

export interface RouterRow {
  id: number;
  site_name: string;
  brand: string;
  model?: string | null;
  mac_address?: string | null;
  lan_subnet?: string | null;
  voice_vlan_id: number;
  voice_subnet: string;
  disable_sip_alg: number;
  enable_qos: number;
  notes?: string | null;
  custom_script?: string | null;
  last_fetched_at?: string | null;
  last_ip?: string | null;
  created_at?: string;
}

export interface AdminUserRow {
  id: number;
  username: string;
  password_hash: string;
  salt: string;
  display_name: string;
  role: string;
  permissions: string;
  is_active: number;
  last_login_at?: string | null;
  created_at?: string;
}

export interface AdminSessionRow {
  token: string;
  user_id: number;
  expires_at: string;
  created_at?: string;
  username?: string;
  display_name?: string;
  role?: string;
  is_active?: number;
  permissions?: string;
}

export interface ActivityLogRow {
  id: number;
  event_type: string;
  details: string;
  ip_address?: string | null;
  created_at: string;
}

export interface DiscoveredDeviceRow {
  mac_address: string;
  brand: string;
  model: string;
  ip_address: string;
  user_agent?: string | null;
  status: 'PENDING_ADOPTION' | 'ADOPTED' | 'IGNORED';
  first_seen_at?: string;
  last_seen_at?: string;
}

export interface FirmwareBinaryRow {
  id: number;
  category?: 'handset' | 'router' | string;
  brand: string;
  model: string;
  version: string;
  filename: string;
  filepath?: string | null;
  file_size?: number | null;
  status: 'VENDOR_CLOUD' | 'DOWNLOADED' | 'NOT_DOWNLOADED' | 'ERROR' | string;
  download_url?: string | null;
  local_path?: string | null;
  sha256?: string | null;
  error_message?: string | null;
  downloaded_at?: string | null;
  updated_at?: string;
}

export interface MessageRow {
  id: number;
  conversation_id: string;
  sender_id: string;
  message_type: string;
  content: string;
  file_id: string | null;
  file_name: string | null;
  file_size: number | null;
  timestamp: string;
}

export interface MediaVaultFileRow {
  file_id: string;
  original_name: string;
  mime_type: string;
  file_size: number;
  stored_path: string;
  uploaded_by: string;
  conversation_id: string | null;
  created_at: string;
}

export interface GdprRetentionPolicyRow {
  id: number;
  chat_retention_days: number;
  media_retention_days: number;
  auto_prune_enabled: number;
  updated_at?: string;
}

export interface GdprAuditCertificateRow {
  id: number;
  certificate_hash: string;
  extension: string;
  records_erased: number;
  timestamp: string;
}

export interface CountRow {
  count: number;
}

export interface TotalBytesRow {
  totalBytes: number;
}

/**
 * Single neutral fallback for the rare case where the server_config row cannot
 * be read. It mirrors the schema defaults: hosts, URLs and accounts are never
 * built in and must come from the database (seeded from .env / admin input).
 */
export const defaultServerConfig: ServerConfigRow = {
  id: 1,
  pbx_server: '',
  pbx_port: 5060,
  pbx_transport: 'UDP',
  data_handler_url: '',
  license_key: null,
  api_key: null,
  brand_name: 'MerlinSIP',
  primary_color: '#0284c7',
  accent_color: '#0369a1',
  logo_url: '/assets/logo.png',
  auto_adopt_enabled: 0,
  auto_sync_enabled: 1,
  auto_sync_interval_mins: 5,
  pbx_type: 'yeastar_api',
  api_host: '',
  api_port: 8260,
  api_protocol: 'https',
  api_path: 'api/v2.0.0',
  api_user: '',
  api_secret: '',
  verify_ssl: 0
};
