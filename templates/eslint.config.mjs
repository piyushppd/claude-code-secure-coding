// ESLint 9+/10 flat config with eslint-plugin-security.
// Install as devDependencies: npm i -D eslint @eslint/js eslint-plugin-security
// (add typescript-eslint for TypeScript projects).
import js from "@eslint/js";
import security from "eslint-plugin-security";

export default [
  { ignores: ["node_modules/**", "dist/**", "build/**", "coverage/**", ".security-audit/**"] },
  js.configs.recommended,
  security.configs.recommended,
  {
    rules: {
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
    },
  },
];
