export const HOME_ROUTE = 'Home' as const;
export const FORGOT_ROUTE = 'Forgot' as const;
export const LOGIN_ROUTE = 'Login' as const;

export type RootParams = {
  Login: undefined;
  Home: { email: string };
  Forgot: undefined;
};
