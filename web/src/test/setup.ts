// Vitest setup: jest-dom matchers and DOM cleanup after each test.
// Uses: @testing-library/jest-dom, @testing-library/react. Used by: vite.config.ts (test.setupFiles).
import '@testing-library/jest-dom/vitest'
import { cleanup } from '@testing-library/react'
import { afterEach } from 'vitest'

afterEach(cleanup)
