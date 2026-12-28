import { Button, buttonVariants } from '@unrealshadow/ui-kit/components/button'
import { Card, CardContent } from '@unrealshadow/ui-kit/components/card'
import {
  Outlet,
  createRootRouteWithContext,
  type ErrorComponentProps,
} from '@tanstack/react-router'

import { BASE_HREF } from '#/lib/base-path'
import { AuthProvider } from '#/lib/auth/context'
import type { RuntimeConfig } from '#/lib/config'
import { LocaleProvider, resolveCurrentLocale, translate } from '#/lib/i18n'
import { RuntimeConfigProvider } from '#/lib/runtime-config'

export interface RouterContext {
  config: RuntimeConfig
}

function RootComponent() {
  const { config } = Route.useRouteContext()
  return (
    <RuntimeConfigProvider config={config}>
      <LocaleProvider>
        <AuthProvider>
          <Outlet />
        </AuthProvider>
      </LocaleProvider>
    </RuntimeConfigProvider>
  )
}

function NotFoundComponent() {
  const locale = resolveCurrentLocale()
  return (
    <main className="mx-auto flex min-h-screen w-full max-w-3xl flex-col justify-center p-6">
      <Card className="console-card border border-border">
        <CardContent role="alert" className="block p-6">
          <h1 className="text-lg font-semibold">{translate(locale, 'notFoundTitle')}</h1>
          <p className="mt-2 text-sm text-muted-foreground">
            {translate(locale, 'notFoundDescription')}
          </p>
          <a
            href={BASE_HREF}
            className={buttonVariants({ className: 'mt-5' })}
          >
            {translate(locale, 'backToDashboard')}
          </a>
        </CardContent>
      </Card>
    </main>
  )
}

function RootErrorComponent(_props: ErrorComponentProps) {
  const locale = resolveCurrentLocale()
  return (
    <main className="mx-auto flex min-h-screen w-full max-w-3xl flex-col justify-center p-6">
      <Card className="console-card border border-border">
        <CardContent role="alert" className="block p-6">
          <h1 className="text-lg font-semibold">{translate(locale, 'errorTitle')}</h1>
          <p className="mt-2 text-sm text-muted-foreground">
            {translate(locale, 'errorDescriptionFallback')}
          </p>
          <Button
            type="button"
            className="mt-4"
            onClick={() => window.location.reload()}
          >
            {translate(locale, 'retry')}
          </Button>
        </CardContent>
      </Card>
    </main>
  )
}

export const Route = createRootRouteWithContext<RouterContext>()({
  component: RootComponent,
  notFoundComponent: NotFoundComponent,
  errorComponent: RootErrorComponent,
})
