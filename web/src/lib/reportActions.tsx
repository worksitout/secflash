// Extra buttons for the report's header (next to Compare), given by the page that shows the
// report: ReportPage puts Export there. A context, so the full and the compact report both show
// them without passing props through every layer.
// Uses: react. Used by: pages/reports/ReportPage (provides), components/report/ReportHead (shows).
import { createContext, type ReactNode, useContext } from 'react'

export const ReportActions = createContext<ReactNode>(null)

export const useReportActions = () => useContext(ReportActions)
