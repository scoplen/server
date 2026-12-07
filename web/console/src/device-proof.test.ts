// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { test } from "node:test";
import { DeviceProofActions } from "./device-proof.ts";
import {
  RequestFailure,
  TeamApi,
  operationId,
  type ApiResponse,
  type Method,
  type RequestOptions,
} from "./team.ts";

const account = operationId(),
  organization = operationId(),
  membership = operationId(),
  linkId = operationId(),
  revision = operationId(),
  device = "019a0000-0000-7000-8000-000000000001";
const root = `/api/v1/orgs/${organization}/auth-proof`;
const context = { organization_id: organization, membership_id: membership };
const link = {
  ...context,
  id: linkId,
  etag: `"${linkId}"`,
  created_at: new Date().toISOString(),
};
const connection = {
  id: revision,
  etag: `"${revision}"`,
  issuer: "https://issuer.example/Team",
  client_id: "console",
  space_id: "spc_Example",
};
const enrolled = {
  id: device,
  display_name: "Work laptop",
  enrolled_at: link.created_at,
};
const devicePage = { ...context, items: [enrolled], next_cursor: null };
const navigation = connection.issuer + "/authorize?state=example";
const reply = (value?: unknown, etag: string | null = null) => ({
  value,
  etag,
});

function pending() {
  return {
    ...context,
    id: operationId(),
    status: "pending",
    device_id: device,
    link_id: linkId,
    connection_revision: revision,
    expires_at: new Date(Date.now() + 120_000).toISOString(),
  };
}

function fixture() {
  const calls: { method: Method; path: string; options?: RequestOptions }[] =
    [];
  const responses: (ApiResponse | Promise<ApiResponse> | Error)[] = [];
  const transport = {
    origin: "https://console.example",
    sessionGeneration: 0,
    async request(method: Method, path: string, options?: RequestOptions) {
      calls.push({ method, path, options });
      assert.ok(responses.length, "unexpected request");
      const response = responses.shift()!;
      if (response instanceof Error) throw response;
      return response;
    },
  };
  const api = new TeamApi(transport);
  api.accountId = account;
  return {
    actions: new DeviceProofActions(api, link, connection),
    calls,
    responses,
    transport,
  };
}

test("device sign-in uses the displayed device and active revision and checks the original attempt", async () => {
  const { actions, calls, responses } = fixture();
  const attempt = pending();
  const statusPath = `${root}/attempts/${attempt.id}`;
  const proofExpiry = new Date(Date.now() + 45_000).toISOString();
  responses.push(
    reply(devicePage),
    reply({ ...attempt, authorization_url: navigation }),
    reply(attempt),
    reply({ ...attempt, status: "verified", proof_expires_at: proofExpiry }),
  );
  await assert.rejects(actions.start(device), { code: "link_review_required" });
  await actions.devices();
  await assert.rejects(actions.start(operationId()), {
    code: "link_review_required",
  });
  await actions.start(device);
  assert.equal(actions.attempt?.url, navigation);
  await actions.status();
  assert.equal(actions.attempt?.data.status, "pending");
  await actions.status();
  assert.deepEqual(actions.attempt?.data, {
    ...attempt,
    status: "verified",
    proof_expires_at: proofExpiry,
  });
  assert.equal(actions.attempt?.url, undefined);
  await assert.rejects(actions.abandon(), { code: "link_review_required" });
  assert.deepEqual(calls, [
    {
      method: "GET",
      path: `${root}/devices?limit=50`,
      options: { maximum: 65_536 },
    },
    {
      method: "POST",
      path: `${root}/attempts`,
      options: {
        body: { device_id: device },
        etag: connection.etag,
        success: 201,
      },
    },
    { method: "GET", path: statusPath, options: undefined },
    { method: "GET", path: statusPath, options: undefined },
  ]);
});

test("device pages preserve the bound membership and validate forward-only pagination", async () => {
  const { actions, calls, responses } = fixture();
  const devices = Array.from({ length: 50 }, (_, index) => ({
    ...enrolled,
    id: "019a0000-0000-7000-8000-" + String(index + 1).padStart(12, "0"),
  }));
  const cursor = devices[49].id;
  const first = { ...devicePage, items: devices, next_cursor: cursor };
  responses.push(
    reply(first),
    reply(devicePage),
    reply({ ...devicePage, membership_id: operationId() }),
  );
  await actions.devices();
  assert.deepEqual(actions.page, first);
  await assert.rejects(actions.devices(true), { code: "invalid_response" });
  assert.equal(calls[1].path, `${root}/devices?limit=50&cursor=${cursor}`);
  assert.equal(actions.page, undefined);
  await assert.rejects(actions.devices(), { code: "invalid_response" });
  assert.equal(actions.page, undefined);
});

test("foreign or malformed start responses expose no navigation and require expiry before retry", async () => {
  for (const change of [
    { organization_id: operationId() },
    { device_id: operationId() },
    { link_id: operationId() },
    { connection_revision: operationId() },
    { authorization_url: "https://unreviewed.example/authorize" },
    {
      authorization_url: "https://issuer.example@unreviewed.example/authorize",
    },
  ]) {
    const { actions, calls, responses } = fixture();
    responses.push(
      reply(devicePage),
      reply({ ...pending(), authorization_url: navigation, ...change }),
    );
    await actions.devices();
    await assert.rejects(actions.start(device), {
      code: "invalid_response",
      changed: true,
    });
    assert.equal(actions.attempt, undefined);
    assert.ok(actions.waitRemaining > 0);
    await assert.rejects(actions.start(device), {
      code: "link_review_required",
    });
    assert.equal(calls.length, 2);
  }
});

test("a lost start is not replayed and a confirmed abandonment clears known navigation", async () => {
  const lost = fixture();
  lost.responses.push(
    reply(devicePage),
    new RequestFailure("response_lost", 0, true),
  );
  await lost.actions.devices();
  await assert.rejects(lost.actions.start(device), { code: "response_lost" });
  await assert.rejects(lost.actions.start(device), {
    code: "link_review_required",
  });
  assert.equal(lost.calls.length, 2);

  const { actions, calls, responses } = fixture();
  const attempt = pending();
  responses.push(
    reply(devicePage),
    reply({ ...attempt, authorization_url: navigation }),
    new RequestFailure("response_lost", 0, true),
    reply(attempt),
    reply(),
  );
  await actions.devices();
  await actions.start(device);
  await assert.rejects(actions.abandon(), { code: "response_lost" });
  assert.equal(actions.attempt?.url, undefined);
  await assert.rejects(actions.start(device), { code: "link_review_required" });
  await actions.status();
  await actions.abandon();
  assert.equal(actions.attempt, undefined);
  assert.equal(actions.remaining, 0);
  assert.deepEqual(calls.at(-1), {
    method: "DELETE",
    path: `${root}/attempts/${attempt.id}`,
    options: { success: 204 },
  });
});

test("a late start response after a session change drops all device data", async () => {
  const { actions, responses, transport } = fixture();
  const deferred = Promise.withResolvers<ApiResponse>();
  responses.push(reply(devicePage), deferred.promise);
  await actions.devices();
  const starting = actions.start(device);
  transport.sessionGeneration++;
  deferred.resolve(reply({ ...pending(), authorization_url: navigation }));
  await assert.rejects(starting, { code: "session_changed" });
  assert.equal(actions.attempt, undefined);
  assert.equal(actions.page, undefined);
  assert.equal(actions.waitRemaining, 0);
});
