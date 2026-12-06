// The Start here group's pages in sidebar order: What SecFlash is, Install, Your first report,
// The first hour, Where things are. INSTALL_PAGE is exported by itself for its test.
// Uses: ./introduction, ./install, ./quickstart, ./whereThingsAre. Used by: ../index, ../../install.test.
import type { DocPage } from '../types'
import { INSTALL_PAGE } from './install'
import { INTRODUCTION_PAGE } from './introduction'
import { FIRST_HOUR_PAGE, QUICKSTART_PAGE } from './quickstart'
import { WHERE_THINGS_ARE_PAGE } from './whereThingsAre'

export { INSTALL_PAGE }

export const START_PAGES: DocPage[] = [
  INTRODUCTION_PAGE,
  INSTALL_PAGE,
  QUICKSTART_PAGE,
  FIRST_HOUR_PAGE,
  WHERE_THINGS_ARE_PAGE,
]
