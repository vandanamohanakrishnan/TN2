// Cross-platform first-run setup: creates .dev.vars with a random local secret.
import { existsSync, writeFileSync } from "node:fs"; import { randomBytes } from "node:crypto";
if (!existsSync(".dev.vars")) { writeFileSync(".dev.vars", "SECRET_KEY=" + randomBytes(32).toString("hex") + "\n"); console.log("Created .dev.vars"); } else console.log(".dev.vars already exists");
