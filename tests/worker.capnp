using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [(name = "demo", worker = (
    compatibilityDate = "2025-09-01",
    modules = [(name = "main", esModule = embed "../.check/demo.js")]
  ))]
);
