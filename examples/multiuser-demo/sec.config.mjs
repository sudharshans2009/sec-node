export default {
  source: { directory: "./src" },
  output: { directory: "./src" },
  signing: {
    privateKey: "../../keys/sec-private.pem",
    publicKey: "../../keys/sec-public.pem",
  },
};
