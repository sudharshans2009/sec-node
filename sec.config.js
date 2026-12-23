export default {
  source: { directory: "./examples/calculator-demo/src" },
  output: { directory: "./examples/calculator-demo/src" },
  signing: {
    privateKey: "./keys/sec-private.pem",
    publicKey: "./keys/sec-public.pem",
  },
};
