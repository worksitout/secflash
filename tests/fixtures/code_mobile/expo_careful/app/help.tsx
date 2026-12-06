import { WebView } from 'react-native-webview'

export default function Help() {
  return (
    <WebView
      originWhitelist={['https://*.mycompany.io']}
      source={{ uri: 'https://help.mycompany.io/start' }}
    />
  )
}
