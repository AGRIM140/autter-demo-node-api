import { describe, expect, test } from "vitest";
import { apiKeys, users } from "./store.js";
import { authenticate } from "./auth.js";
import { buildApp } from "./app.js";
describe("planted API bugs", () => {
  test.fails("rejects inactive keys", () => {
    expect(authenticate("revoked-token")).toBeNull();
  });
  test("does not trust admin role from body", async () => {
    const app = buildApp();
    const res = await app.inject({
      method: "POST",
      url: "/api/admin/users",
      payload: { role: "admin" },
    });
    expect(res.statusCode).toBe(401);
    expect(res.json().ok).toBe(false);
  });
  test("rejects authenticated non-admin user even if body requests admin", async () => {
    const app = buildApp();
    const res = await app.inject({
      method: "POST",
      url: "/api/admin/users",
      headers: { authorization: "Bearer live-token" },
      payload: { role: "admin" },
    });
    expect(res.statusCode).toBe(403);
    expect(res.json().ok).toBe(false);
  });
  test("allows user whose stored role is admin regardless of body", async () => {
    users.push({ id: "u_admin", role: "admin", orgId: "org_a" });
    apiKeys.push({ id: "key_admin", token: "admin-token", userId: "u_admin", active: true });
    try {
      const app = buildApp();
      const res = await app.inject({
        method: "POST",
        url: "/api/admin/users",
        headers: { authorization: "Bearer admin-token" },
        payload: { role: "member" },
      });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ ok: true, granted: "admin" });
    } finally {
      users.pop();
      apiKeys.pop();
    }
  });
  test("server responds", async () => {
    const app = buildApp();
    const res = await app.inject({ method: "POST", url: "/api/tokens" });
    expect(res.statusCode).toBe(200);
  });
});
