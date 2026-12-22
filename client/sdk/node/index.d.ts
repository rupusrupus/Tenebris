export interface TenebrisProfile {
  client_id: string;
  server_host: string;
  device_secret: string;
  knock_secret: string;
  spa_port?: number;
  slot_seconds?: number;
}

export interface TenebrisOpenResult {
  host: string;
  service: string;
  slot: number;
  knock_ports: number[];
  spa_port: number;
  dynamic_port: number;
  dry_run: boolean;
}

export function deriveKnockKey(knockSecret: Buffer): Buffer;
export function deriveSpaKeys(deviceSecret: Buffer): { spaKey: Buffer; dynKey: Buffer };
export function computeKnockSequence(knockKey: Buffer, slot: number, steps?: number): number[];
export function computeDynamicPort(dynKey: Buffer, slot: number, service?: string): number;
export function buildSpaPacket(clientId: string, deviceSecret: Buffer, service: string, ts?: number): Buffer;

export class TenebrisClient {
  constructor(profile: TenebrisProfile);
  static fromProfile(path: string): TenebrisClient;
  open(service?: string, options?: { dryRun?: boolean }): Promise<TenebrisOpenResult>;
}
