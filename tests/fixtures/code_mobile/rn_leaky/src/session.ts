import AsyncStorage from '@react-native-async-storage/async-storage'

const TOKEN_KEY = 'auth_token'
export const save = (t: string) => AsyncStorage.setItem(TOKEN_KEY, t)
