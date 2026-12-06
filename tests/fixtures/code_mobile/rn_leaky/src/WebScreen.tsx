import { WebView } from 'react-native-webview'

export const Web = () => (
  <WebView
    originWhitelist={['*']}
    injectedJavaScript={"window.ReactNativeWebView.postMessage('hi')"}
    source={{ uri: 'https://fieldapp.io/embed' }}
  />
)
