// supabase functions deploy app-check. Routes, secrets and the HTTP contract:
// README, "Exchange Edge Function".
import { handle } from "./handler.ts";

Deno.serve((req) => handle(req));
