import { initBotId } from "botid/client/core";

const hostname = typeof window !== "undefined" ? window.location.hostname : "";
const isLocalPreview =
  hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1" || hostname === "[::1]";

if (!isLocalPreview) {
  initBotId({
    protect: [
      {
        path: "/api/check",
        method: "POST",
      },
    ],
  });
}
