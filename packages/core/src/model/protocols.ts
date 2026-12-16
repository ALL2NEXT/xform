export type Protocol =
  | {
      protocol: "ssr";
      method: string;
      variant: string;
      variantParam?: string;
      obfs: string;
      obfsParam?: string;
      password: string;
    }
  | {
      protocol: "hysteria";
      auth?: string;
      authString?: string;
      upMbps: number;
      downMbps: number;
      obfs?: string;
    }
  | {
      protocol: "ss";
      method: string;
      password: string;
      plugin?: string;
      pluginOptions?: string;
    }
  | { protocol: "vmess"; uuid: string; alterId: number; cipher: string }
  | { protocol: "vless"; uuid: string; flow?: string; encryption?: string }
  | { protocol: "trojan"; password: string }
  | { protocol: "naive"; username?: string; password?: string; quic?: boolean }
  | {
      protocol: "anytls";
      password: string;
      checkSeconds?: number;
      timeoutSeconds?: number;
      minIdle?: number;
    }
  | {
      protocol: "hysteria2";
      password: string;
      ports?: string[];
      upMbps?: number;
      downMbps?: number;
      hopSeconds?: number;
      obfs?: string;
      obfsPassword?: string;
    }
  | { protocol: "tuic"; uuid: string; password: string; congestion?: string }
  | {
      protocol: "http" | "socks";
      username?: string;
      password?: string;
      version?: string;
    };
