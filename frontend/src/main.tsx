import '@fontsource-variable/figtree'
import { MutationCache, QueryCache, QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router'
import { ApiError } from './api'
import { App } from './App'
import { SessionGate } from './session'
import './index.css'

// Sessão vencida em qualquer tela leva de volta ao login.
const onError = (error: Error) => {
  if (error instanceof ApiError && error.status === 401) {
    const me = client.getQueryState(['me'])
    if (me?.status === 'success') client.resetQueries({ queryKey: ['me'] })
  }
}
const client: QueryClient = new QueryClient({
  queryCache: new QueryCache({ onError }),
  mutationCache: new MutationCache({ onError }),
  defaultOptions: {
    queries: { retry: (count, error) => count < 2 && !(error instanceof ApiError && error.status in { 401: 1, 403: 1, 404: 1 }) },
  },
})

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <QueryClientProvider client={client}>
      <BrowserRouter>
        <SessionGate>
          <App />
        </SessionGate>
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
)
