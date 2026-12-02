import { useEffect, useRef, useState } from "react"

import { AuthAlert } from "@/components/auth-ui"
import type { CaptchaWidget } from "@/lib/branding"

type Turnstile = {
  render: (container: HTMLElement, options: Record<string, unknown>) => string
  remove: (widgetId: string) => void
}

declare global {
  interface Window {
    turnstile?: Turnstile
  }
}

const TURNSTILE_SCRIPT =
  "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit"

let turnstileLoader: Promise<Turnstile> | undefined

/** Load the Turnstile script once per page. A failed load can be retried. */
function loadTurnstile(): Promise<Turnstile> {
  turnstileLoader ??= new Promise<Turnstile>((resolve, reject) => {
    if (window.turnstile) {
      resolve(window.turnstile)
      return
    }
    const script = document.createElement("script")
    script.src = TURNSTILE_SCRIPT
    script.async = true
    script.onload = () =>
      window.turnstile
        ? resolve(window.turnstile)
        : reject(new Error("Turnstile did not initialise"))
    script.onerror = () => reject(new Error("Could not load Turnstile"))
    document.head.appendChild(script)
  }).catch((err) => {
    turnstileLoader = undefined
    throw err
  })
  return turnstileLoader
}

function TurnstileChallenge({
  siteKey,
  onToken,
}: {
  siteKey: string
  onToken: (token: string) => void
}) {
  const container = useRef<HTMLDivElement>(null)
  const latestOnToken = useRef(onToken)
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    latestOnToken.current = onToken
  }, [onToken])

  useEffect(() => {
    let widgetId: string | undefined
    let cancelled = false
    const emit = (token: string) => latestOnToken.current(token)

    loadTurnstile()
      .then((turnstile) => {
        if (cancelled || !container.current) return
        widgetId = turnstile.render(container.current, {
          sitekey: siteKey,
          theme: "auto",
          size: "flexible",
          callback: (token: string) => emit(token),
          "expired-callback": () => emit(""),
          "error-callback": () => emit(""),
        })
      })
      .catch(() => {
        if (!cancelled) setFailed(true)
      })

    return () => {
      cancelled = true
      if (widgetId !== undefined) window.turnstile?.remove(widgetId)
    }
  }, [siteKey])

  if (failed) {
    return (
      <AuthAlert message="The security check could not be loaded. Check your connection and reload the page." />
    )
  }
  return <div ref={container} className="min-h-[65px] w-full" />
}

/** Renders the challenge the instance requires and reports its response. */
export function CaptchaChallenge({
  widget,
  onToken,
}: {
  widget: CaptchaWidget
  onToken: (token: string) => void
}) {
  if (widget.provider === "turnstile" && widget.siteKey) {
    return <TurnstileChallenge siteKey={widget.siteKey} onToken={onToken} />
  }
  return (
    <AuthAlert
      message={`This instance requires a "${widget.provider}" security check, which this interface does not support.`}
    />
  )
}
