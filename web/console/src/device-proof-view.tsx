// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useId, useRef, useState } from "react";
import { DeviceProofActions } from "./device-proof.ts";
import { requestFeedback } from "./feedback.ts";
import type {
  OrganizationLinkConnection,
  OrganizationMemberLink,
} from "./generated/api.ts";
import { useLocale } from "./locale.tsx";
import { RequestFailure, type TeamApi } from "./team.ts";

export type DeviceProofActivity = { busy: boolean; pending: boolean };

export function DeviceProofPanel({
  api,
  link,
  connection,
  disabled,
  onActivity,
}: {
  api: TeamApi;
  link: OrganizationMemberLink;
  connection: OrganizationLinkConnection;
  disabled: boolean;
  onActivity: (activity: DeviceProofActivity) => void;
}) {
  const { t } = useLocale();
  const heading = useId();
  const selector = useId();
  const controller = useRef<DeviceProofActions | null>(null);
  const running = useRef(false);
  const [busy, setBusy] = useState(false);
  const [selected, select] = useState("");
  const [failure, setFailure] = useState<unknown>();
  const [notice, setNotice] = useState("");
  const [, refresh] = useState(0);
  const actions = controller.current;
  const attempt = actions?.attempt;
  const page = actions?.page;
  const wait = actions?.waitRemaining ?? 0;
  const remaining = actions?.remaining ?? 0;
  const pending = remaining > 0 || wait > 0;
  const blocked = disabled || busy;
  const generation = api.transport.sessionGeneration;

  useEffect(() => {
    const current = new DeviceProofActions(api, link, connection);
    controller.current = current;
    setBusy(false);
    select("");
    setFailure(undefined);
    setNotice("");
    refresh((n) => n + 1);
    return () => {
      current.dispose();
      controller.current = null;
      running.current = false;
      onActivity({ busy: false, pending: false });
    };
  }, [api, connection, generation, link, onActivity]);

  useEffect(() => {
    onActivity({ busy, pending });
  }, [busy, onActivity, pending]);

  useEffect(() => {
    const deadline = Math.min(remaining || Infinity, wait || Infinity);
    if (!Number.isFinite(deadline)) return;
    const timer = window.setTimeout(
      () => refresh((n) => n + 1),
      Math.ceil(deadline),
    );
    return () => window.clearTimeout(timer);
  }, [remaining, wait]);

  async function run(
    action: (current: DeviceProofActions) => Promise<void>,
    message = "",
  ) {
    const current = controller.current;
    if (!current || disabled || running.current) return;
    running.current = true;
    setBusy(true);
    setFailure(undefined);
    setNotice("");
    try {
      await action(current);
      if (controller.current === current) setNotice(message);
    } catch (error) {
      if (controller.current === current) setFailure(error);
    } finally {
      if (controller.current === current) {
        running.current = false;
        setBusy(false);
      }
    }
  }

  function load(next: boolean) {
    select("");
    void run((current) => current.devices(next));
  }

  return (
    <section className="form-fields" aria-labelledby={heading} aria-busy={busy}>
      <h3 id={heading}>{t("Device sign-in", "设备登录")}</h3>
      {!page && !pending && (
        <div className="inline-actions">
          <button
            type="button"
            className="secondary"
            disabled={blocked}
            onClick={() => load(false)}
          >
            {t("Show enrolled devices", "查看已登记设备")}
          </button>
        </div>
      )}
      {page && !pending && page.items.length > 0 && (
        <div className="form-fields">
          <label htmlFor={selector}>{t("Enrolled device", "已登记设备")}</label>
          <select
            id={selector}
            disabled={blocked}
            value={selected}
            onChange={(event) => select(event.currentTarget.value)}
          >
            <option value="" disabled>
              {t("Choose a device", "选择设备")}
            </option>
            {page.items.map((device) => (
              <option key={device.id} value={device.id}>
                {device.display_name || t("Unnamed device", "未命名设备")} ·{" "}
                {device.id.slice(-8)}
              </option>
            ))}
          </select>
          <div className="inline-actions">
            <button
              type="button"
              className="primary-button"
              disabled={blocked || !selected}
              onClick={() => void run((current) => current.start(selected))}
            >
              {t("Start device sign-in", "开始设备登录")}
            </button>
            <button
              type="button"
              className="secondary"
              disabled={blocked}
              onClick={() => load(false)}
            >
              {t("Refresh devices", "刷新设备")}
            </button>
            {page.next_cursor && (
              <button
                type="button"
                className="secondary"
                disabled={blocked}
                onClick={() => load(true)}
              >
                {t("Next devices", "下一页设备")}
              </button>
            )}
          </div>
        </div>
      )}
      {page && !page.items.length && !pending && (
        <div className="form-fields">
          <p role="status">
            {t(
              "Enroll a device in Scoplen, then refresh this list.",
              "请在 Scoplen 登记设备，然后刷新列表。",
            )}
          </p>
          <div className="inline-actions">
            <button
              type="button"
              className="secondary"
              disabled={blocked}
              onClick={() => load(false)}
            >
              {t("Refresh devices", "刷新设备")}
            </button>
          </div>
        </div>
      )}
      {busy && (
        <p role="status">
          {t("Contacting the Scoplen server…", "正在连接 Scoplen 服务器…")}
        </p>
      )}
      {wait > 0 && (
        <p role="status">
          {t(
            "A device sign-in may already be open. Wait up to five minutes before trying again.",
            "可能已有设备登录正在进行。请最多等待五分钟后重试。",
          )}
        </p>
      )}
      {attempt?.data.status === "pending" && (
        <div className="form-fields">
          <p role="status">
            {t(
              "Sign in with the provider in a separate tab, then check the result here.",
              "请在另一个标签页完成身份提供方登录，再返回此处查看结果。",
            )}
          </p>
          <div className="inline-actions">
            {attempt.url && !blocked && (
              <a
                className="provider-sign-in"
                href={attempt.url}
                target="_blank"
                rel="noopener noreferrer"
                referrerPolicy="no-referrer"
              >
                {t("Open provider sign-in", "打开身份提供方登录")}
              </a>
            )}
            <button
              type="button"
              className="secondary"
              disabled={blocked}
              onClick={() => void run((current) => current.status())}
            >
              {t("Check sign-in result", "查看登录结果")}
            </button>
            <button
              type="button"
              className="secondary"
              disabled={blocked}
              onClick={() =>
                void run(
                  (current) => current.abandon(),
                  t("Device sign-in abandoned.", "已放弃设备登录。"),
                )
              }
            >
              {t("Abandon sign-in", "放弃登录")}
            </button>
          </div>
        </div>
      )}
      {attempt?.data.status === "verified" && (
        <p role="status">
          {t(
            "Device sign-in verified. Evidence expires at",
            "设备登录已验证，证明失效时间为",
          )}{" "}
          <time dateTime={attempt.data.proof_expires_at}>
            {attempt.data.proof_expires_at}
          </time>
        </p>
      )}
      {attempt?.data.status === "failed" && (
        <p role="status">
          {t(
            "Device sign-in failed. Review the selected device and try again.",
            "设备登录失败。请核对所选设备后重试。",
          )}
        </p>
      )}
      {notice && <p role="status">{notice}</p>}
      {failure !== undefined && (
        <p className="notice error" role="alert">
          {failure instanceof RequestFailure && failure.code === "policy.denied"
            ? t(
                "Sign in again with your Scoplen password and start within five minutes.",
                "请重新使用 Scoplen 密码登录，并在五分钟内开始。",
              )
            : requestFeedback(failure, t)}
        </p>
      )}
    </section>
  );
}
