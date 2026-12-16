// Verify the source revision behind each rule. This does not run the app.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { clientCapabilities } from "../packages/core/dist/index.js";

const files = {
  v2rayNG: [
    "V2rayNG/app/src/main/java/com/v2ray/ang/fmt/",
    {
      "VlessFmt.kt":
        "7F66EC72ACB8DD36226936552AD109525A30F240A099A1AE4D72FA8F0B1F4885",
      "FmtBase.kt":
        "BA13522D717BEE1A668D839F9C6AC937B7C706A27FBB27C6B7010282951371CB",
    },
  ],
  v2rayN: [
    "v2rayN/ServiceLib/Handler/Fmt/",
    {
      "AnytlsFmt.cs":
        "6A03F9C4F6787A9F1E2C52204C757310B04FE7F0767426874E192D49C6EA0B44",
      "VLESSFmt.cs":
        "DB41EFD8D68C975697053A0583E4841D91E8F191C6F15D3BEBD5B4DE5986F636",
      "BaseFmt.cs":
        "7A59CDD4D1D98942C7C2A78ED97A2F8C2353E155227EF835C25C9CFA9ECE061F",
    },
  ],
  NekoBox: [
    "app/src/main/java/moe/matsuri/nb4a/proxy/anytls/",
    {
      "AnyTLSFmt.kt":
        "B9ABF5FED3127F515B0C508807F658984151E4ED274B925A2295D224A25142CF",
    },
  ],
};
for (const [client, [path, sums]] of Object.entries(files)) {
  const rule = clientCapabilities[client];
  const url =
    "https://raw.githubusercontent.com/" +
    rule.reference.replace("@", "/") +
    "/" +
    path;
  for (const [file, hash] of Object.entries(sums)) {
    const data = execFileSync("curl", [
      "-fsSL",
      "--retry",
      "2",
      "--max-time",
      "30",
      url + file,
    ]);
    if (createHash("sha256").update(data).digest("hex").toUpperCase() !== hash)
      throw Error("Unexpected source " + file);
    console.log(client, rule.version, file, "source hash OK");
  }
}
