import { useEffect, useState } from 'react'
import { fetchEventSource } from '@microsoft/fetch-event-source'
import { useQueryClient } from '@tanstack/react-query'
import { useAuth } from '@/store/auth'
import { runningStatuses } from '@/lib/constants'
import { refreshSession } from '@/lib/api'
import type { ScanTask } from '@/types'

export function useTaskSSE(task: ScanTask | undefined) {
  const [live, setLive] = useState<ScanTask | undefined>(task)
  const [message, setMessage] = useState('')
  const [connected, setConnected] = useState(false)
  const queryClient = useQueryClient()
  const accessToken = useAuth((state) => state.accessToken)
  useEffect(() => { setLive(task) }, [task])
  const taskId = task?.id
  const status = task?.status
  useEffect(() => {
    if (!taskId || !status || !runningStatuses.includes(status)) { setConnected(false); return }
    const controller = new AbortController()
    let active = true
    let refreshed = false
    const invalidate = () => {
      for (const queryKey of [['task', taskId], ['tasks'], ['dashboard'], ['components', taskId], ['vulnerabilities', taskId], ['ai-analyses', taskId], ['task-logs', taskId]]) queryClient.invalidateQueries({ queryKey })
    }
    fetchEventSource(`/api/v1/tasks/${taskId}/events`, {
      headers: { Authorization: `Bearer ${accessToken}`, Accept: 'text/event-stream' },
      signal: controller.signal,
      openWhenHidden: true,
      async onopen(response) {
        if (!response.ok) throw new Error(response.status === 401 ? 'SESSION_EXPIRED' : `实时连接失败（HTTP ${response.status}）`)
        refreshed = false
        setConnected(true)
      },
      onmessage(event) {
        if (!active || !event.data) return
        try {
          const data = JSON.parse(event.data) as ScanTask & { message?: string }
          if (data.status) setLive((current) => ({ ...current, ...data }))
          if (data.message) setMessage(data.message)
          if (event.event === 'completed' || event.event === 'finished' || event.event === 'failed') {
            invalidate()
            controller.abort()
          }
        } catch { /* malformed keepalive payloads do not overwrite scan state */ }
      },
      onerror(error) {
        if (active) setConnected(false)
        if (active && !refreshed && error instanceof Error && error.message === 'SESSION_EXPIRED') {
          refreshed = true
          void refreshSession()
        }
        throw error
      },
    }).catch(() => { if (active) setConnected(false) })
    return () => { active = false; setConnected(false); controller.abort() }
  }, [taskId, status, accessToken, queryClient])
  return { task: live ?? task, message, connected }
}
