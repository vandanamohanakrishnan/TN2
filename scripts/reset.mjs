// Deletes the local database so the next `npm run dev` re-creates it with fresh demo data.
import { rmSync } from "node:fs"; rmSync(".wrangler/state", { recursive: true, force: true }); console.log("Local database and uploads cleared.");
