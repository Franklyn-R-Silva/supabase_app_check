// supabase functions deploy app-check. Deploying: README, "Exchange Edge
// Function"; secrets and the HTTP contract: docs/reference.md.
import { handle } from "./handler.ts";

Deno.serve((req) => handle(req));
