export default {
  source: { directory: "./src-sec" },
  output: { directory: "./public/sec" },
  signing: {
    privateKey: "../../keys/sec-private.pem",
    publicKey: "../../keys/sec-public.pem",
  },
};
