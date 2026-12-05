import { NextResponse, type NextRequest } from "next/server";
import { readSession } from "@/app/api/_lib/sessions";

/**
 * Page gate (M10): the workspace console is only rendered for a signed-in
 * operator or admin. The /api proxy enforces the same rule server-side for
 * every data route, so this is not a client-side flag.
 */
export function proxy(request: NextRequest) {
  const token = request.cookies.get("asg_admin")?.value ?? null;
  if (readSession(token)) return NextResponse.next();
  const login = new URL("/login", request.url);
  login.searchParams.set("next", request.nextUrl.pathname);
  return NextResponse.redirect(login);
}

export const config = {
  matcher: ["/workspace", "/workspace/:path*"],
};
