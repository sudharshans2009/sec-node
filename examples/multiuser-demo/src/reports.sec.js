export default {
  version: "2.0",
  name: "multiuser-reports",
  users: {
    viewer: { permissions: ["viewReport"] },
    editor: { permissions: ["viewReport", "createReport"] },
    admin: { permissions: ["*"] },
  },
};
