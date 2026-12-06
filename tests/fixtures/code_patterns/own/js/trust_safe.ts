// Careful version: Angular cleans the value; only the app's own text is trusted as it is.
import { Component, Input, SecurityContext } from '@angular/core'
import { DomSanitizer, SafeHtml } from '@angular/platform-browser'

@Component({ selector: 'app-note', template: '<div [innerHTML]="html"></div>' })
export class NoteComponent {
  html: SafeHtml | null = ''
  badge = this.sanitizer.bypassSecurityTrustHtml('<b>new</b>')

  constructor(private sanitizer: DomSanitizer) {}

  @Input() set text(value: string) {
    this.html = this.sanitizer.sanitize(SecurityContext.HTML, value)
  }
}
