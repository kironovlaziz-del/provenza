// ESLint for the dashboard: Next.js' own rule sets (core web vitals and
// TypeScript). CI runs `npm run lint`, which fails on any error or warning.
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

const config = [
  ...nextVitals,
  ...nextTs,
  {
    // These rules prepare code for the React Compiler, which the dashboard
    // does not use: they flag the ordinary pattern of loading data in an
    // effect (set-state-in-effect), reading a ref or the clock while
    // rendering (refs, purity). Without the compiler none of these is a bug.
    rules: {
      "react-hooks/set-state-in-effect": "off",
      "react-hooks/refs": "off",
      "react-hooks/purity": "off",
    },
  },
  { ignores: [".next/**", "out/**", "node_modules/**", "coverage/**", "next-env.d.ts"] },
];

export default config;
