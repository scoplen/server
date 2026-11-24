// SPDX-License-Identifier: AGPL-3.0-only
import type {
  OrganizationDeviceProofAttempt,
  OrganizationLinkConnection,
  OrganizationMemberLink,
  OrganizationProofDevicePage,
} from "./generated/api.ts";
import { providerNavigation } from "./issuer-draft.ts";
import { RequestFailure, resourceTimestamp, type TeamApi } from "./team.ts";
import { object, text, uuid } from "./wire.ts";

const windowMs = 300_000;
type Context = { organization_id: string; membership_id: string };
type Attempt = {
  data: OrganizationDeviceProofAttempt;
  deadline: number;
  url?: string;
};

function exact(value: unknown, keys: string[]) {
  const fields = object(value);
  if (
    Object.keys(fields).length !== keys.length ||
    !keys.every((key) => key in fields)
  )
    throw new Error("Invalid device sign-in response fields.");
  return fields;
}

function bound(fields: Record<string, unknown>, context: Context) {
  if (
    fields.organization_id !== context.organization_id ||
    fields.membership_id !== context.membership_id
  )
    throw new Error("Unexpected device sign-in membership.");
}

function validated<T>(status: number, changed: boolean, parse: () => T): T {
  try {
    return parse();
  } catch {
    throw new RequestFailure("invalid_response", status, changed);
  }
}

export class DeviceProofActions {
  readonly #api: TeamApi;
  readonly #account: string;
  readonly #generation?: number;
  readonly #context: Context;
  readonly #path: string;
  readonly #connection: OrganizationLinkConnection;
  readonly #link: string;
  #disposed = false;
  #busy = false;
  #attempt?: Attempt;
  #waitUntil = 0;
  page?: OrganizationProofDevicePage;

  constructor(
    api: TeamApi,
    link: OrganizationMemberLink,
    connection: OrganizationLinkConnection,
  ) {
    this.#api = api;
    this.#account = uuid(api.accountId);
    this.#generation = api.transport.sessionGeneration;
    this.#context = {
      organization_id: uuid(link.organization_id),
      membership_id: uuid(link.membership_id),
    };
    this.#link = uuid(link.id);
    this.#connection = { ...connection };
    this.#path = `/api/v1/orgs/${link.organization_id}/auth-proof`;
  }

  get attempt() {
    const current = this.#attempt;
    return current && (current.data.status !== "pending" || this.remaining > 0)
      ? current
      : undefined;
  }

  get remaining() {
    const item = this.#attempt;
    return item?.data.status === "pending"
      ? Math.max(
          0,
          Math.min(
            item.deadline - performance.now(),
            Date.parse(item.data.expires_at) - Date.now(),
          ),
        )
      : 0;
  }

  get waitRemaining() {
    return Math.max(0, this.#waitUntil - performance.now());
  }

  dispose() {
    this.#disposed = true;
    this.page = undefined;
    this.#attempt = undefined;
    this.#waitUntil = 0;
  }

  #check() {
    if (
      this.#disposed ||
      this.#api.accountId !== this.#account ||
      this.#api.transport.sessionGeneration !== this.#generation
    ) {
      this.dispose();
      throw new RequestFailure("session_changed");
    }
  }

  async #run(action: () => Promise<void>) {
    this.#check();
    if (this.#busy) throw new RequestFailure("link_busy");
    this.#busy = true;
    try {
      await action();
    } finally {
      this.#busy = false;
      this.#check();
    }
  }

  async devices(next = false) {
    await this.#run(async () => {
      const cursor = next ? this.page?.next_cursor : null;
      if (next && !cursor) throw new RequestFailure("link_review_required");
      this.page = undefined;
      const url =
        this.#path + "/devices?limit=50" + (cursor ? "&cursor=" + cursor : "");
      const reply = await this.#api.transport.request("GET", url, {
        maximum: 65_536,
      });
      this.#check();
      this.page = validated(200, false, () => {
        const page = exact(reply.value, [
          "organization_id",
          "membership_id",
          "items",
          "next_cursor",
        ]);
        bound(page, this.#context);
        if (
          reply.etag !== null ||
          !Array.isArray(page.items) ||
          page.items.length > 50
        )
          throw new Error("Invalid device page.");
        let previous = cursor ?? "";
        const items = page.items.map((raw: unknown) => {
          const row = exact(raw, ["id", "display_name", "enrolled_at"]);
          const id = uuid(row.id),
            display_name = text(row.display_name);
          if (
            id <= previous ||
            new TextEncoder().encode(display_name).length > 128 ||
            /\p{Cc}/u.test(display_name)
          )
            throw new Error("Invalid enrolled device.");
          previous = id;
          return {
            id,
            display_name,
            enrolled_at: resourceTimestamp(row.enrolled_at),
          };
        });
        if (
          page.next_cursor !== null &&
          (items.length !== 50 || page.next_cursor !== previous)
        )
          throw new Error("Invalid device page continuation.");
        return {
          ...this.#context,
          items,
          next_cursor: page.next_cursor as string | null,
        };
      });
    });
  }

  #readAttempt(
    value: unknown,
    device: string,
    start: boolean,
  ): OrganizationDeviceProofAttempt {
    const status = object(value).status;
    const keys = [
      "id",
      "organization_id",
      "membership_id",
      "device_id",
      "link_id",
      "connection_revision",
      "expires_at",
      "status",
    ];
    if (start) keys.push("authorization_url");
    if (status === "verified") keys.push("proof_expires_at");
    const fields = exact(value, keys);
    bound(fields, this.#context);
    if (
      fields.device_id !== device ||
      fields.link_id !== this.#link ||
      fields.connection_revision !== this.#connection.id ||
      (start && status !== "pending")
    )
      throw new Error("Unexpected device sign-in attempt.");
    const common = {
      ...this.#context,
      id: uuid(fields.id),
      device_id: device,
      link_id: this.#link,
      connection_revision: this.#connection.id,
      expires_at: resourceTimestamp(fields.expires_at),
    };
    if (status === "verified") {
      const proof_expires_at = resourceTimestamp(fields.proof_expires_at);
      if (Date.parse(proof_expires_at) <= Date.now())
        throw new Error("Expired device sign-in.");
      return { ...common, status, proof_expires_at };
    }
    if (status !== "pending" && status !== "failed")
      throw new Error("Invalid device sign-in status.");
    return { ...common, status };
  }

  async start(device: string) {
    await this.#run(async () => {
      if (
        this.remaining ||
        this.waitRemaining ||
        !this.page?.items.some((item) => item.id === device)
      )
        throw new RequestFailure("link_review_required");
      this.#attempt = undefined;
      try {
        const reply = await this.#api.transport.request(
          "POST",
          this.#path + "/attempts",
          {
            body: { device_id: device },
            etag: this.#connection.etag,
            success: 201,
          },
        );
        this.#check();
        this.#attempt = validated(201, true, () => {
          const data = this.#readAttempt(reply.value, device, true);
          const duration = Date.parse(data.expires_at) - Date.now();
          if (reply.etag !== null || !(duration > 0 && duration <= windowMs))
            throw new Error("Invalid device sign-in deadline.");
          const url = providerNavigation(
            object(reply.value).authorization_url,
            this.#connection.issuer,
          );
          return { data, url, deadline: performance.now() + duration };
        });
      } catch (error) {
        this.#check();
        if (
          !(error instanceof RequestFailure) ||
          error.changed ||
          error.status === 409
        )
          this.#waitUntil = performance.now() + windowMs;
        if (
          error instanceof RequestFailure &&
          [401, 403, 404, 409, 412].includes(error.status)
        )
          this.page = undefined;
        throw error;
      }
    });
  }

  async status() {
    await this.#run(async () => {
      const current = this.#attempt;
      if (!current || !this.remaining)
        throw new RequestFailure("link_review_required");
      this.#attempt = { ...current, url: undefined };
      const reply = await this.#api.transport.request(
        "GET",
        this.#path + "/attempts/" + current.data.id,
      );
      this.#check();
      this.#attempt = validated(200, false, () => {
        const data = this.#readAttempt(
          reply.value,
          current.data.device_id,
          false,
        );
        if (
          reply.etag !== null ||
          data.id !== current.data.id ||
          data.expires_at !== current.data.expires_at
        )
          throw new Error("Different device sign-in attempt.");
        return {
          ...current,
          data,
          url: data.status === "pending" ? current.url : undefined,
        };
      });
    });
  }

  async abandon() {
    await this.#run(async () => {
      const current = this.#attempt;
      if (!current || !this.remaining)
        throw new RequestFailure("link_review_required");
      this.#attempt = { ...current, url: undefined };
      const reply = await this.#api.transport.request(
        "DELETE",
        this.#path + "/attempts/" + current.data.id,
        { success: 204 },
      );
      this.#check();
      if (reply.etag !== null || reply.value !== undefined)
        throw new RequestFailure("invalid_response", 204, true);
      this.#attempt = undefined;
    });
  }
}
