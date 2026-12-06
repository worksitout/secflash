// Sample for own-js-template: the engine is imported under another name, and the posted text
// is compiled as the template.
import { Body, Controller, Post } from '@nestjs/common'
import * as tpl from 'dot'

@Controller('preview')
export class PreviewController {
  @Post()
  preview (@Body() posted): string {
    const source = posted.toString().trim()
    return tpl.template(source)({}) // expect: own-js-template
  }
}
