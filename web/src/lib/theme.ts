// Theme choice (dark, light, system) and text size (small, default, large): saved in
// localStorage, applied as data-theme and data-text-size on <html> (the sizes are in tokens.css).
// Uses: localStorage, matchMedia. Used by: src/main.tsx, Settings > Appearance.
export type ThemeChoice = 'dark' | 'light' | 'system'
const KEY = 'secflash-theme'

export function getChoice(): ThemeChoice {
  try {
    const v = localStorage.getItem(KEY)
    if (v === 'dark' || v === 'light' || v === 'system') return v
  } catch {
    /* storage can be blocked */
  }
  return 'dark'
}

export function resolve(choice: ThemeChoice): 'dark' | 'light' {
  if (choice !== 'system') return choice
  return window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'
}

export function applyTheme(choice: ThemeChoice = getChoice()) {
  document.documentElement.dataset.theme = resolve(choice)
}

export function setChoice(choice: ThemeChoice) {
  try {
    localStorage.setItem(KEY, choice)
  } catch {
    /* ignore */
  }
  applyTheme(choice)
}

export type TextSize = 'small' | 'default' | 'large'
const SIZE_KEY = 'secflash-text-size'
const SIZES: TextSize[] = ['small', 'default', 'large']

export function getTextSize(): TextSize {
  try {
    const v = localStorage.getItem(SIZE_KEY)
    // 'larger' was a fourth step once; a browser that still has it saved gets Large.
    if (v === 'larger') return 'large'
    if (v && (SIZES as string[]).includes(v)) return v as TextSize
  } catch {
    /* storage can be blocked */
  }
  return 'default'
}

export function applyTextSize(size: TextSize = getTextSize()) {
  if (size === 'default') delete document.documentElement.dataset.textSize
  else document.documentElement.dataset.textSize = size
}

export function setTextSize(size: TextSize) {
  try {
    localStorage.setItem(SIZE_KEY, size)
  } catch {
    /* ignore */
  }
  applyTextSize(size)
}

/** Apply now and follow the OS when the choice is "system". */
export function initTheme() {
  applyTheme()
  applyTextSize()
  window.matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => {
    if (getChoice() === 'system') applyTheme('system')
  })
}
