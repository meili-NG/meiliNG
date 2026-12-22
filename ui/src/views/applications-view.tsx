import { useEffect, useState, type FormEvent, type ReactNode } from "react"
import {
  ArrowLeftIcon,
  GlobeIcon,
  KeyRoundIcon,
  LockIcon,
  PlusIcon,
  XIcon,
} from "lucide-react"

import { EmptyState } from "@/components/app-shell"
import { SettingsRow, SettingsSection } from "@/components/dashboard-shell"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { CopyableId } from "@/components/ui/copyable-id"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Field, FieldError, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { ApiError } from "@/lib/api"
import {
  getApplications,
  getApplication,
  createApplication,
  deleteApplication,
  updateApplication,
  type Application,
} from "@/lib/applications"
import {
  getSecrets,
  createSecret,
  deleteSecret,
  getRedirectUris,
  addRedirectUri,
  deleteRedirectUri,
  getLogoutSettings,
  setLogoutSettings,
  getTokenSigning,
  setTokenSigning,
  type ClientSecret,
  type ClientRedirectUri,
  type ClientLogoutSettings,
  type ClientTokenSigning,
} from "@/lib/oauth2"

type ApplicationsViewProps = {
  userId: string
  onHeaderActionChange?: (action: ReactNode | null) => void
}

export function ApplicationsView({ userId, onHeaderActionChange }: ApplicationsViewProps) {
  const [apps, setApps] = useState<Application[]>([])
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [creating, setCreating] = useState(false)

  const [name, setName] = useState("")
  const [privacy, setPrivacy] = useState("")
  const [terms, setTerms] = useState("")
  const [redirectUri, setRedirectUri] = useState("")
  const [formError, setFormError] = useState<string | null>(null)
  const [pending, setPending] = useState(false)

  useEffect(() => {
    getApplications(true)
      .then((r) => setApps(r.data))
      .catch((err) =>
        setError(
          err instanceof ApiError ? err.message : "Failed to load applications",
        ),
      )
  }, [userId])

  useEffect(() => {
    if (!onHeaderActionChange) return
    onHeaderActionChange(
      selectedId ? (
        <Button type="button" variant="outline" onClick={() => setSelectedId(null)}>
          <ArrowLeftIcon data-icon="inline-start" />
          Back
        </Button>
      ) : (
        <Button type="button" onClick={() => setCreating(true)}>
          <PlusIcon data-icon="inline-start" />
          New application
        </Button>
      ),
    )
    return () => onHeaderActionChange(null)
  }, [selectedId, onHeaderActionChange])

  function closeCreate() {
    setCreating(false)
    setName("")
    setPrivacy("")
    setTerms("")
    setRedirectUri("")
    setFormError(null)
  }

  async function onCreate(event: FormEvent) {
    event.preventDefault()
    setFormError(null)
    setPending(true)
    try {
      await createApplication(userId, {
        name,
        redirectURIs: redirectUri ? [redirectUri] : [],
        privacy,
        terms,
      })
      const refreshed = await getApplications(true)
      setApps(refreshed.data)
      closeCreate()
    } catch (err) {
      setFormError(
        err instanceof ApiError ? err.message : "Failed to create application",
      )
    } finally {
      setPending(false)
    }
  }

  if (selectedId) {
    return (
      <ApplicationDetail
        appId={selectedId}
        onChanged={(app) =>
          setApps((prev) => prev.map((a) => (a.id === app.id ? app : a)))
        }
        onDeleted={() => {
          setApps((prev) => prev.filter((a) => a.id !== selectedId))
          setSelectedId(null)
        }}
      />
    )
  }

  return (
    <div className="flex flex-col gap-8">
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      ) : null}

      {apps.length > 0 ? (
        <ul className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          {apps.map((c) => (
            <li key={c.id}>
              <button
                type="button"
                className="w-full rounded-lg border border-border p-4 text-left transition-colors hover:bg-muted/50 focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none"
                onClick={() => setSelectedId(c.id)}
              >
                <span className="text-sm font-medium">{c.name}</span>
                <span className="mt-0.5 block truncate text-xs text-muted-foreground">
                  {c.id}
                </span>
              </button>
            </li>
          ))}
        </ul>
      ) : (
        <EmptyState
          icon={KeyRoundIcon}
          title="No applications yet"
          description="Register an application to let it sign users in with this account."
        />
      )}

      <Dialog
        open={creating}
        onOpenChange={(open) => {
          if (!open) closeCreate()
        }}
      >
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>New application</DialogTitle>
            <DialogDescription>Register an application you own.</DialogDescription>
          </DialogHeader>
          <form id="create-app" className="flex flex-col gap-4" onSubmit={onCreate}>
            <FieldGroup>
              <Field data-invalid={formError ? true : undefined}>
                <FieldLabel htmlFor="app-name">Application name</FieldLabel>
                <Input
                  id="app-name"
                  type="text"
                  autoFocus
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="app-privacy">Privacy policy URL</FieldLabel>
                <Input
                  id="app-privacy"
                  type="url"
                  required
                  value={privacy}
                  onChange={(e) => setPrivacy(e.target.value)}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="app-terms">Terms of service URL</FieldLabel>
                <Input
                  id="app-terms"
                  type="url"
                  required
                  value={terms}
                  onChange={(e) => setTerms(e.target.value)}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="app-redirect">
                  OAuth2 redirect URI (optional)
                </FieldLabel>
                <Input
                  id="app-redirect"
                  type="url"
                  value={redirectUri}
                  onChange={(e) => setRedirectUri(e.target.value)}
                />
                {formError ? <FieldError>{formError}</FieldError> : null}
              </Field>
            </FieldGroup>
          </form>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={closeCreate}>
              Cancel
            </Button>
            <Button type="submit" form="create-app" disabled={pending}>
              {pending ? "Creating…" : "Create application"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}

// The value the algorithm select uses for the instance's primary algorithm,
// which the API names with an empty string.
const PRIMARY_ALGORITHM = "__primary__"

/** Which list the add-URI dialog adds to. */
type UriKind = "redirect" | "post-logout" | null

function ApplicationDetail({
  appId,
  onChanged,
  onDeleted,
}: {
  appId: string
  onChanged: (app: Application) => void
  onDeleted: () => void
}) {
  const [app, setApp] = useState<Application | null>(null)
  const [secrets, setSecrets] = useState<ClientSecret[]>([])
  const [redirectUris, setRedirectUris] = useState<ClientRedirectUri[]>([])
  const [logout, setLogout] = useState<ClientLogoutSettings | null>(null)
  const [signing, setSigning] = useState<ClientTokenSigning | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [pending, setPending] = useState(false)

  const [editName, setEditName] = useState("")
  const [editType, setEditType] = useState<"confidential" | "public">("confidential")
  const [editAlg, setEditAlg] = useState("")
  const [editBackchannel, setEditBackchannel] = useState("")
  const [editFrontchannel, setEditFrontchannel] = useState("")

  const [addingUri, setAddingUri] = useState<UriKind>(null)
  const [newUri, setNewUri] = useState("")
  const [formError, setFormError] = useState<string | null>(null)
  const [confirmDelete, setConfirmDelete] = useState(false)

  useEffect(() => {
    setLoading(true)
    Promise.all([
      getApplication(appId),
      getSecrets(appId),
      getRedirectUris(appId),
      getLogoutSettings(appId),
      getTokenSigning(appId),
    ])
      .then(([a, s, r, l, t]) => {
        setApp(a)
        setEditName(a.name)
        setEditType(a.isPublicClient ? "public" : "confidential")
        setSecrets(s)
        setRedirectUris(r)
        setLogout(l)
        setEditBackchannel(l.backchannelLogoutUri)
        setEditFrontchannel(l.frontchannelLogoutUri)
        setSigning(t)
        setEditAlg(t.idTokenSignedResponseAlg)
      })
      .catch((err) =>
        setError(
          err instanceof ApiError ? err.message : "Failed to load application",
        ),
      )
      .finally(() => setLoading(false))
  }, [appId])

  /** Runs an action, showing its error at the top of the page. */
  async function act(fn: () => Promise<void>, fallback: string) {
    setError(null)
    setPending(true)
    try {
      await fn()
      return true
    } catch (err) {
      setError(err instanceof ApiError ? err.message : fallback)
      return false
    } finally {
      setPending(false)
    }
  }

  if (loading) {
    return (
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <Skeleton className="h-40 w-full" />
        <Skeleton className="h-40 w-full" />
      </div>
    )
  }

  if (!app || !logout || !signing) {
    return (
      <Alert variant="destructive">
        <AlertDescription>{error ?? "Application not found"}</AlertDescription>
      </Alert>
    )
  }

  const applicationDirty =
    editName.trim() !== app.name ||
    (editType === "public") !== app.isPublicClient ||
    editAlg !== signing.idTokenSignedResponseAlg
  const logoutDirty =
    editBackchannel.trim() !== logout.backchannelLogoutUri ||
    editFrontchannel.trim() !== logout.frontchannelLogoutUri

  const algorithmItems: Record<string, string> = {
    [PRIMARY_ALGORITHM]: signing.availableAlgorithms[0]
      ? `Instance default (${signing.availableAlgorithms[0]})`
      : "Instance default",
  }
  for (const alg of signing.availableAlgorithms) algorithmItems[alg] = alg

  async function saveApplication(event: FormEvent) {
    event.preventDefault()
    if (!app || !signing) return
    await act(async () => {
      if (editName.trim() !== app.name || (editType === "public") !== app.isPublicClient) {
        await updateApplication(appId, {
          name: editName.trim(),
          isPublicClient: editType === "public",
        })
        const updated = await getApplication(appId)
        setApp(updated)
        onChanged(updated)
      }
      if (editAlg !== signing.idTokenSignedResponseAlg) {
        await setTokenSigning(appId, editAlg)
        setSigning({ ...signing, idTokenSignedResponseAlg: editAlg })
      }
    }, "Failed to save application")
  }

  async function saveLogout(event: FormEvent) {
    event.preventDefault()
    if (!logout) return
    const next = {
      ...logout,
      backchannelLogoutUri: editBackchannel.trim(),
      frontchannelLogoutUri: editFrontchannel.trim(),
    }
    await act(async () => {
      await setLogoutSettings(appId, next)
      setLogout(next)
    }, "Failed to save logout settings")
  }

  function openAddUri(kind: Exclude<UriKind, null>) {
    setAddingUri(kind)
    setNewUri("")
    setFormError(null)
  }

  function closeAddUri() {
    setAddingUri(null)
    setNewUri("")
    setFormError(null)
  }

  async function onAddUri(event: FormEvent) {
    event.preventDefault()
    if (!logout) return
    setFormError(null)
    setPending(true)
    try {
      if (addingUri === "redirect") {
        await addRedirectUri(appId, newUri)
        setRedirectUris(await getRedirectUris(appId))
      } else {
        const next = {
          ...logout,
          postLogoutRedirectUris: [...logout.postLogoutRedirectUris, newUri],
        }
        await setLogoutSettings(appId, next)
        setLogout(next)
      }
      closeAddUri()
    } catch (err) {
      setFormError(err instanceof ApiError ? err.message : "Failed to add URI")
    } finally {
      setPending(false)
    }
  }

  return (
    <div className="flex flex-col gap-8">
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      ) : null}

      <div className="flex min-w-0 flex-col gap-1">
        <h2 className="text-lg font-semibold">{app.name}</h2>
        <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
          <span>Client ID</span>
          <CopyableId value={app.id} />
        </div>
      </div>

      <div className="grid grid-cols-1 gap-8 md:grid-cols-2">
        <form className="flex flex-col gap-6" onSubmit={saveApplication}>
          <SettingsSection
            title="Application"
            action={
              applicationDirty ? (
                <Button type="submit" disabled={pending || editName.trim() === ""}>
                  {pending ? "Saving…" : "Save"}
                </Button>
              ) : null
            }
          >
            <SettingsRow label="Name">
              <Input
                type="text"
                required
                value={editName}
                onChange={(e) => setEditName(e.target.value)}
              />
            </SettingsRow>

            <SettingsRow
              label="Client type"
              description="Public clients, such as single-page and mobile apps, cannot keep a secret and must use PKCE."
            >
              <Tabs
                value={editType}
                onValueChange={(v) => setEditType(v as "confidential" | "public")}
              >
                <TabsList className="grid w-full grid-cols-2">
                  <TabsTrigger value="confidential">
                    <LockIcon data-icon="inline-start" />
                    Confidential
                  </TabsTrigger>
                  <TabsTrigger value="public">
                    <GlobeIcon data-icon="inline-start" />
                    Public
                  </TabsTrigger>
                </TabsList>
              </Tabs>
            </SettingsRow>

            <SettingsRow
              label="ID token signing"
              description="The algorithm ID and logout tokens for this application are signed with."
            >
              <Select
                items={algorithmItems}
                value={editAlg || PRIMARY_ALGORITHM}
                onValueChange={(v) =>
                  setEditAlg(!v || v === PRIMARY_ALGORITHM ? "" : v)
                }
              >
                <SelectTrigger className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {Object.entries(algorithmItems).map(([alg, label]) => (
                    <SelectItem key={alg} value={alg}>
                      {label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </SettingsRow>
          </SettingsSection>
        </form>

        <SettingsSection
          title="Client secrets"
          action={
            <Button
              type="button"
              variant="link"
              className="h-auto p-0 text-sm"
              disabled={pending}
              onClick={() =>
                void act(async () => {
                  await createSecret(appId)
                  setSecrets(await getSecrets(appId))
                }, "Failed to generate secret")
              }
            >
              <PlusIcon data-icon="inline-start" />
              Generate
            </Button>
          }
        >
          {secrets.length > 0 ? (
            <ul className="flex flex-col gap-2">
              {secrets.map((s) => (
                <li key={s.id} className="flex items-center justify-between gap-3">
                  <CopyableId value={s.client_secret} truncate={24} />
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    aria-label="Delete secret"
                    disabled={pending}
                    onClick={() =>
                      void act(async () => {
                        await deleteSecret(appId, s.id)
                        setSecrets((prev) => prev.filter((x) => x.id !== s.id))
                      }, "Failed to delete secret")
                    }
                  >
                    <XIcon />
                  </Button>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-muted-foreground">None</p>
          )}
        </SettingsSection>

        <SettingsSection
          title="Redirect URIs"
          action={
            <Button
              type="button"
              variant="link"
              className="h-auto p-0 text-sm"
              onClick={() => openAddUri("redirect")}
            >
              <PlusIcon data-icon="inline-start" />
              Add
            </Button>
          }
        >
          {redirectUris.length > 0 ? (
            <ul className="flex flex-col gap-2">
              {redirectUris.map((u) => (
                <li key={u.id} className="flex items-center justify-between gap-3">
                  <span className="truncate font-mono text-xs">{u.redirect_uri}</span>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    aria-label={`Remove ${u.redirect_uri}`}
                    disabled={pending}
                    onClick={() =>
                      void act(async () => {
                        await deleteRedirectUri(appId, u.id)
                        setRedirectUris((prev) => prev.filter((x) => x.id !== u.id))
                      }, "Failed to remove redirect URI")
                    }
                  >
                    <XIcon />
                  </Button>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-muted-foreground">None</p>
          )}
        </SettingsSection>

        <SettingsSection
          title="Post-logout redirect URIs"
          description="Where signing out from this application may return to."
          action={
            <Button
              type="button"
              variant="link"
              className="h-auto p-0 text-sm"
              onClick={() => openAddUri("post-logout")}
            >
              <PlusIcon data-icon="inline-start" />
              Add
            </Button>
          }
        >
          {logout.postLogoutRedirectUris.length > 0 ? (
            <ul className="flex flex-col gap-2">
              {logout.postLogoutRedirectUris.map((uri) => (
                <li key={uri} className="flex items-center justify-between gap-3">
                  <span className="truncate font-mono text-xs">{uri}</span>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    aria-label={`Remove ${uri}`}
                    disabled={pending}
                    onClick={() => {
                      const next = {
                        ...logout,
                        postLogoutRedirectUris: logout.postLogoutRedirectUris.filter(
                          (u) => u !== uri,
                        ),
                      }
                      void act(async () => {
                        await setLogoutSettings(appId, next)
                        setLogout(next)
                      }, "Failed to remove post-logout redirect URI")
                    }}
                  >
                    <XIcon />
                  </Button>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-muted-foreground">None</p>
          )}
        </SettingsSection>

        <form className="flex flex-col gap-6" onSubmit={saveLogout}>
          <SettingsSection
            title="Logout notifications"
            description="How this application is told a user signed out. Leave empty for none."
            action={
              logoutDirty ? (
                <Button type="submit" disabled={pending}>
                  {pending ? "Saving…" : "Save"}
                </Button>
              ) : null
            }
          >
            <SettingsRow
              label="Back-channel logout URI"
              description="Receives a logout token from the server."
            >
              <Input
                type="url"
                placeholder="https://example.com/logout/backchannel"
                value={editBackchannel}
                onChange={(e) => setEditBackchannel(e.target.value)}
              />
            </SettingsRow>
            <SettingsRow
              label="Front-channel logout URI"
              description="Loaded in the user's browser."
            >
              <Input
                type="url"
                placeholder="https://example.com/logout/frontchannel"
                value={editFrontchannel}
                onChange={(e) => setEditFrontchannel(e.target.value)}
              />
            </SettingsRow>
          </SettingsSection>
        </form>
      </div>

      <SettingsSection
        variant="destructive"
        title="Delete application"
        description="Delete this application with its secrets, redirect URIs and the consents users gave it. This cannot be undone."
        action={
          confirmDelete ? (
            <div className="flex flex-wrap gap-2">
              <Button type="button" variant="ghost" onClick={() => setConfirmDelete(false)}>
                Cancel
              </Button>
              <Button
                type="button"
                variant="destructive"
                disabled={pending}
                onClick={() =>
                  void act(async () => {
                    await deleteApplication(appId)
                    onDeleted()
                  }, "Failed to delete application")
                }
              >
                Confirm deletion
              </Button>
            </div>
          ) : (
            <Button type="button" variant="destructive" onClick={() => setConfirmDelete(true)}>
              Delete application
            </Button>
          )
        }
      />

      <Dialog
        open={addingUri !== null}
        onOpenChange={(open) => {
          if (!open) closeAddUri()
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {addingUri === "post-logout"
                ? "Add post-logout redirect URI"
                : "Add redirect URI"}
            </DialogTitle>
            <DialogDescription>
              {addingUri === "post-logout"
                ? "Where signing out from this application may return to, matched exactly."
                : "A callback URL this application may receive authorizations at."}
            </DialogDescription>
          </DialogHeader>
          <form id="add-uri" className="flex flex-col gap-4" onSubmit={onAddUri}>
            <Field>
              <FieldLabel htmlFor="add-uri-value">URI</FieldLabel>
              <Input
                id="add-uri-value"
                type="url"
                required
                autoFocus
                placeholder="https://example.com/callback"
                value={newUri}
                onChange={(e) => setNewUri(e.target.value)}
              />
            </Field>
            {formError ? (
              <Alert variant="destructive">
                <AlertDescription>{formError}</AlertDescription>
              </Alert>
            ) : null}
          </form>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={closeAddUri}>
              Cancel
            </Button>
            <Button type="submit" form="add-uri" disabled={pending}>
              {pending ? "Adding…" : "Add"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
