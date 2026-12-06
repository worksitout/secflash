import { useLocalSearchParams } from 'expo-router'
import { WebView } from 'react-native-webview'

export default function Web() {
  const { url } = useLocalSearchParams<{ url: string }>()
  return <WebView source={{ uri: url }} />
}
