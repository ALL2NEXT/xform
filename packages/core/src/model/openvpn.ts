export interface OpenVpnClient {
  server: string;
  port: number;
  network: "tcp" | "udp";
  ca: string;
  tlsMin: "1.2" | "1.3";
  dataCiphers: string[];
}
