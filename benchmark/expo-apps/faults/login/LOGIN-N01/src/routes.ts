// FAULT LOGIN-N01: the success route name does not exist in the navigator ("Dashboard" instead of "Home").
export const HOME_ROUTE = 'Dashboard' as const;
export const FORGOT_ROUTE = 'Forgot' as const;
export const LOGIN_ROUTE = 'Login' as const;

export type RootParams = {
  Login: undefined;
  Home: { email: string };
  Forgot: undefined;
};
