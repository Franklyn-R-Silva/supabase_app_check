// Supabase's gateway for tool/demo.sh: the app-check function and PostgREST
// under their usual paths, and the example's web build.
import { serveDir } from "jsr:@std/http@1.0.12/file-server";
import { handle } from "../../supabase/functions/app-check/handler.ts";

const REST_URL = Deno.env.get("REST_URL");

Deno.serve({ port: 8000 }, (req) => {
  const { pathname, search } = new URL(req.url);
  if (pathname.startsWith("/functions/v1/app-check/")) return handle(req);
  if (pathname.startsWith("/rest/v1/")) {
    return fetch(REST_URL + pathname.slice("/rest/v1".length) + search, req);
  }
  return serveDir(req, { fsRoot: "/tmp/web", quiet: true });
});
