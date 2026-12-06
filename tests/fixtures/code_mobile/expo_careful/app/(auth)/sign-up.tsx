import * as AppleAuthentication from 'expo-apple-authentication'
import { GoogleSignin } from '@react-native-google-signin/google-signin'
import { supabase } from '../../src/lib/supabase'

export default function SignUp() {
  async function create(email: string, password: string) {
    await supabase.auth.signUp({ email, password })
  }
  async function google() {
    await GoogleSignin.signIn()
  }
  async function apple() {
    await AppleAuthentication.signInAsync({})
  }
  return null
}
