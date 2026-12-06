// Sample for own-js-trust: Angular's HTML check is switched off for a value.
import { Component, Input } from '@angular/core'
import { DomSanitizer, SafeHtml } from '@angular/platform-browser'

@Component({ selector: 'app-note', template: '<div [innerHTML]="html"></div>' })
export class NoteComponent {
  html: SafeHtml = ''

  constructor(private sanitizer: DomSanitizer) {}

  @Input() set text(value: string) {
    this.html = this.sanitizer.bypassSecurityTrustHtml(value) // expect: own-js-trust
  }
}
