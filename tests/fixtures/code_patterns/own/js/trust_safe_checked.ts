// Careful version: an address is trusted only after its origin was found on the app's list.
import { Pipe, PipeTransform } from '@angular/core'
import { DomSanitizer, SafeResourceUrl } from '@angular/platform-browser'

const allowedOrigins = new Set(['https://files.example.com'])

@Pipe({ name: 'frameUrl' })
export class FrameUrlPipe implements PipeTransform {
  constructor(private sanitizer: DomSanitizer) {}

  transform(url: string): SafeResourceUrl {
    const parsed = new URL(url, window.location.origin)
    const originAllowed = allowedOrigins.has(parsed.origin)
    if (!originAllowed) {
      return this.sanitizer.bypassSecurityTrustResourceUrl('')
    }
    return this.sanitizer.bypassSecurityTrustResourceUrl(parsed.toString())
  }
}
