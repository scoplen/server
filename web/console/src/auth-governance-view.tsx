// SPDX-License-Identifier: AGPL-3.0-only
import { useState } from "react";
import { Field } from "./editors.tsx";
import type {
  AuthConnectionResource,
  OrganizationAuthGovernanceSetting,
} from "./generated/api.ts";
import { useLocale } from "./locale.tsx";

export function AuthGovernancePanel({
  connection,
  setting,
  disabled,
  onRead,
  onEnable,
  onDisable,
}: {
  connection: AuthConnectionResource | null | undefined;
  setting: OrganizationAuthGovernanceSetting | null | undefined;
  disabled: boolean;
  onRead: () => void;
  onEnable: (revision: string, key: string) => void;
  onDisable: (revision: string) => void;
}) {
  const { t } = useLocale();
  const [review, setReview] = useState<
    | { action: "enable"; connection: string; setting: string | null }
    | { action: "disable"; setting: string }
  >();
  const active = connection?.data.status === "active" ? connection : undefined;
  const armed =
    setting?.status === "enabled" || setting?.status === "needs_review";
  const needsReview =
    setting?.status === "needs_review" ||
    (setting?.status === "enabled" &&
      connection !== undefined &&
      active?.id !== setting.connection_revision);
  const enable =
    review?.action === "enable" &&
    setting !== undefined &&
    active &&
    review.connection === active.id &&
    review.setting === (setting?.revision ?? null);
  const disable =
    review?.action === "disable" &&
    armed &&
    review.setting === setting.revision;
  return (
    <section className="form-fields" aria-labelledby="auth-governance-heading">
      <h4 id="auth-governance-heading">
        {t("SSH certificate governance", "SSH 证书治理")}
      </h4>
      <p role="status">
        {setting === undefined
          ? t(
              "Read the current requirement before changing it.",
              "请先查看当前要求，再进行更改。",
            )
          : needsReview
            ? t(
                "Auth is still required. Review the new connection and key to restore certificate issuance.",
                "仍需通过 Auth。请核对新连接和密钥，以恢复证书签发。",
              )
            : armed
              ? t(
                  "Certificate issuance and receipt recovery require a current Auth decision.",
                  "签发证书和恢复回执都需要 Auth 的实时决定。",
                )
              : t(
                  "Certificate issuance uses the team's local policy.",
                  "证书签发使用团队的本地策略。",
                )}
      </p>
      <div className="inline-actions">
        <button
          type="button"
          className="secondary"
          disabled={disabled}
          onClick={() => {
            setReview(undefined);
            onRead();
          }}
        >
          {t("Read governance status", "查看治理状态")}
        </button>
        {setting !== undefined && active && !enable && !disable && (
          <button
            type="button"
            className="secondary"
            disabled={disabled}
            onClick={() =>
              setReview({
                action: "enable",
                connection: active.id,
                setting: setting?.revision ?? null,
              })
            }
          >
            {armed
              ? t("Review governance key", "核对治理密钥")
              : t("Review Auth requirement", "核对 Auth 要求")}
          </button>
        )}
        {armed && !enable && !disable && (
          <button
            type="button"
            className="danger"
            disabled={disabled}
            onClick={() =>
              setReview({ action: "disable", setting: setting.revision })
            }
          >
            {t("Review removing Auth requirement", "核对移除 Auth 要求")}
          </button>
        )}
      </div>
      {enable && (
        <form
          className="form-fields"
          autoComplete="off"
          onSubmit={(event) => {
            event.preventDefault();
            if (disabled) return;
            const form = event.currentTarget;
            const credential = form.elements.namedItem(
              "api_key",
            ) as HTMLInputElement;
            const key = credential.value;
            form.reset();
            setReview(undefined);
            onEnable(active.id, key);
          }}
        >
          <p>
            {t(
              "Use a dedicated application API key restricted to the Auth Space shown above. If Auth is unavailable, governed certificates cannot be issued or recovered.",
              "请使用仅限上方所示 Auth Space 的专用应用 API 密钥。Auth 不可用时，受治理的证书无法签发或恢复。",
            )}
          </p>
          <Field label={t("Dedicated Auth API key", "Auth 专用 API 密钥")}>
            <input
              name="api_key"
              type="password"
              required
              disabled={disabled}
              maxLength={1024}
              autoComplete="off"
              spellCheck={false}
              dir="ltr"
            />
          </Field>
          <div className="inline-actions">
            <button className="primary-button" disabled={disabled}>
              {t("Require Auth for SSH certificates", "SSH 证书要求 Auth 授权")}
            </button>
            <button
              type="button"
              className="secondary"
              disabled={disabled}
              onClick={() => setReview(undefined)}
            >
              {t("Cancel", "取消")}
            </button>
          </div>
        </form>
      )}
      {disable && (
        <div className="notice">
          <p>
            {t(
              "New certificate requests will use the team's local policy. This action is recorded in the team audit log.",
              "新的证书请求将使用团队的本地策略。此操作会记录在团队审计日志中。",
            )}
          </p>
          <div className="inline-actions">
            <button
              type="button"
              className="danger"
              disabled={disabled}
              onClick={() => {
                setReview(undefined);
                onDisable(setting.revision);
              }}
            >
              {t("Remove Auth requirement", "移除 Auth 要求")}
            </button>
            <button
              type="button"
              className="secondary"
              disabled={disabled}
              onClick={() => setReview(undefined)}
            >
              {t("Keep Auth requirement", "保留 Auth 要求")}
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
