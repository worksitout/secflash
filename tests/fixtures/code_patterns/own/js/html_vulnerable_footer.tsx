// Callers of the component in html_vulnerable_component.tsx: the address bar handed to it is the
// finding, a value from elsewhere (a server reply) the note.
import { RawMarkup } from './html_vulnerable_component'

export const Footer = ({ reply }: { reply: string }) => (
  <footer>
    <RawMarkup markup={decodeURIComponent(window.location.search)} /> {/* expect: own-js-xss-dom */}
    <RawMarkup tag="p" markup={reply + ' subscribed.'} /> {/* expect: own-js-html-prop */}
    <RawMarkup markup="<b>Thanks</b>" />
  </footer>
)
