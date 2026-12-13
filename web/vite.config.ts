import { defineConfig } from "vite";

// The no-sign-in page is built only by `npm run build:no-sign-in` (`--mode no-sign-in`); the shipped bundle is the app alone.
export default defineConfig(({ mode }) => ({
  build: {
    rollupOptions: {
      input: mode === "no-sign-in" ? { main: "index.html", no_sign_in: "no_sign_in.html" } : { main: "index.html" },
    },
  },
}));
