import { useCallback, useState, type ReactNode } from "react"

import { CaptchaChallenge } from "@/components/captcha"
import { useBranding } from "@/lib/branding"

export type Captcha = {
  /** Whether the instance requires a challenge before sending a code. */
  required: boolean
  /** The current challenge response, or "" until the challenge is passed. */
  token: string
  /** Render a fresh challenge. Tokens are single-use, so call after each request. */
  reset: () => void
  /** The challenge to place in the form, or null when none is required. */
  element: ReactNode
}

/**
 * The bot challenge the instance requires before POST /v2/auth/verify sends a
 * code (GET /v2/instance `captcha`). Absent when the server has none enabled.
 */
export function useCaptcha(enabled = true): Captcha {
  const { captcha } = useBranding()
  const [token, setToken] = useState("")
  const [generation, setGeneration] = useState(0)

  const reset = useCallback(() => {
    setToken("")
    setGeneration((n) => n + 1)
  }, [])

  const active = enabled && captcha !== undefined
  return {
    required: active,
    token: active ? token : "",
    reset,
    element: active ? (
      <CaptchaChallenge key={generation} widget={captcha} onToken={setToken} />
    ) : null,
  }
}
