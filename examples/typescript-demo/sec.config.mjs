export default {
  source: { directory: "./dist/secure" },
  output: { directory: "./dist/secure" },
  signing: {
    privateKey: "../../keys/sec-private.pem",
    publicKey: "../../keys/sec-public.pem",
  },
};
