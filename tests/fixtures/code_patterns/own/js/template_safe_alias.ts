// Careful version: the template is the app's own text; the posted text is a value in it.
import { Body, Controller, Post } from '@nestjs/common'
import * as tpl from 'dot'

const card = tpl.template('<p>{{!it.text}}</p>')

@Controller('preview')
export class PreviewController {
  @Post()
  preview (@Body() posted): string {
    return card({ text: posted.toString().trim() })
  }
}
