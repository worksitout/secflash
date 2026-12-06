import { useRoute } from '@react-navigation/native'
import { WebView } from 'react-native-webview'

const ALLOWED_HOSTS = ['fieldapp.io', 'help.fieldapp.io']

export const Web = () => {
  const route = useRoute()
  const url = new URL(route.params.url)
  if (!ALLOWED_HOSTS.includes(url.hostname)) return null
  return <WebView originWhitelist={['https://*.fieldapp.io']} source={{ uri: url.toString() }} />
}
