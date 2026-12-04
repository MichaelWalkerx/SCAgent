import { create } from 'zustand'
import { persist } from 'zustand/middleware'
import type { User } from '@/types'

type AuthState = {
  accessToken: string
  refreshToken: string
  currentUser: User | null
  permissions: string[]
  setSession: (accessToken: string, refreshToken: string, user: User) => void
  setTokens: (accessToken: string, refreshToken: string) => void
  setUser: (user: User) => void
  clearSession: () => void
  hasPermission: (code: string) => boolean
}

export const useAuth = create<AuthState>()(persist((set, get) => ({
  accessToken: '', refreshToken: '', currentUser: null, permissions: [],
  setSession: (accessToken, refreshToken, user) => set({ accessToken, refreshToken, currentUser: user, permissions: user.permissions ?? [] }),
  setTokens: (accessToken, refreshToken) => set({ accessToken, refreshToken }),
  setUser: (user) => set({ currentUser: user, permissions: user.permissions ?? [] }),
  clearSession: () => set({ accessToken: '', refreshToken: '', currentUser: null, permissions: [] }),
  hasPermission: (code) => get().permissions.includes(code),
}), { name: 'scagent-session' }))
