import demo from "../apps/worker-demo/index.js";
export default {
  async test() {
    const response = await demo.fetch(
      new Request("https://example.org/api/convert", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          input: "trojan://demo@example.org:443",
          target: "mihomo",
        }),
      }),
    );
    if (!response.ok || (await response.json()).status !== "complete")
      throw Error("Worker conversion failed");
  },
};
