import * as Keychain from 'react-native-keychain'
import AsyncStorage from '@react-native-async-storage/async-storage'

export const save = (t: string) => Keychain.setGenericPassword('session', t)
export const setTheme = (t: string) => AsyncStorage.setItem('theme', t)
export const setPush = (t: string) => AsyncStorage.setItem('push_token', t)
