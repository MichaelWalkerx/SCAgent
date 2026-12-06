import axios, { AxiosError } from 'axios'
import type { AxiosRequestConfig } from 'axios'
import { useAuth } from '@/store/auth'

export type Envelope<T> = { code: number; message: string; data: T; request_id?: string }
export const client = axios.create({ baseURL: '/api/v1', timeout: 130000 })

client.interceptors.request.use((config) => {
  const token = useAuth.getState().accessToken
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})

let refreshing: Promise<boolean> | null = null
export async function refreshSession(): Promise<boolean> {
  const { refreshToken, setTokens, clearSession } = useAuth.getState()
  if (!refreshToken) return false
  refreshing ??= axios.post<Envelope<{ access_token: string; refresh_token: string }>>('/api/v1/auth/refresh', { refresh_token: refreshToken }).then(({ data }) => {
    setTokens(data.data.access_token, data.data.refresh_token)
    return true
  }).catch(() => {
    clearSession()
    if (window.location.pathname !== '/login') window.location.assign('/login')
    return false
  }).finally(() => { refreshing = null })
  return refreshing
}

client.interceptors.response.use((response) => response, async (error: AxiosError<Envelope<unknown>>) => {
  const original = error.config as (AxiosRequestConfig & { _retried?: boolean }) | undefined
  if (error.response?.status === 401 && original && !original._retried && !original.url?.includes('/auth/')) {
    original._retried = true
    if (await refreshSession()) return client(original)
  }
  return Promise.reject(error)
})

export async function api<T>(config: AxiosRequestConfig): Promise<T> {
  const response = await client.request<Envelope<T>>(config)
  return response.data.data
}

export function errorMessage(error: unknown, fallback = '操作失败，请稍后重试'): string {
  if (axios.isAxiosError<Envelope<unknown>>(error)) {
    return error.response?.data?.message || (error.code === 'ECONNABORTED' ? '请求超时，请检查服务状态' : error.message === 'Network Error' ? '无法连接后端服务，请确认 Go API 已启动' : fallback)
  }
  return error instanceof Error ? error.message : fallback
}

function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = filename
  anchor.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export async function downloadSBOM(id: number, taskNo: string) {
  const response = await client.get<Blob>(`/tasks/${id}/sbom`, { responseType: 'blob' })
  saveBlob(response.data, `${taskNo}-cyclonedx-1.7.json`)
}

export async function downloadTaskReport(id: number, taskNo: string, format: 'excel' | 'pdf') {
  const response = await client.get<Blob>(`/tasks/${id}/reports/${format}`, { responseType: 'blob', timeout: 0 })
  saveBlob(response.data, `${taskNo}-commercial-report.${format === 'excel' ? 'xlsx' : 'pdf'}`)
}

export async function downloadAssetSearch(params: Record<string, unknown>) {
  const response = await client.get<Blob>('/assets/components/export', { params, responseType: 'blob', timeout: 0 })
  saveBlob(response.data, `scagent-component-search-${new Date().toISOString().slice(0, 10)}.xlsx`)
}
