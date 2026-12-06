// Sample for the sign-in token rules: checks switched off and a short secret in the code.
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace Shop.Auth
{
    public static class TokenSetup
    {
        public static TokenValidationParameters Loose()
        {
            return new TokenValidationParameters
            {
                RequireSignedTokens = false, // expect: own-cs-jwt-noverify
                ValidateLifetime = false, // expect: own-cs-jwt-lifetime
                IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("dev-secret")) // expect: own-cs-jwt-secret
            };
        }

        private const string SigningText = "topsecret";

        public static TokenValidationParameters Unchecked()
        {
            var parameters = new TokenValidationParameters();
            parameters.SignatureValidator = (token, p) => new JwtSecurityToken(token); // expect: own-cs-jwt-noverify
            parameters.IssuerSigningKey = new SymmetricSecurityKey(Encoding.ASCII.GetBytes(SigningText)); // expect: own-cs-jwt-secret
            return parameters;
        }
    }
}
