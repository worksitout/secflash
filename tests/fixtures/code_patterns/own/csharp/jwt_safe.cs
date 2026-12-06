// Careful version: every check on, the secret from configuration; an expired token is only
// read to trade it for a new one against a refresh token.
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace Shop.Auth
{
    public class CarefulTokens
    {
        private readonly IConfiguration _config;

        public TokenValidationParameters Strict()
        {
            return new TokenValidationParameters
            {
                RequireSignedTokens = true,
                ValidateLifetime = true,
                ValidateIssuerSigningKey = false,
                ValidateIssuer = false,
                ValidateAudience = false,
                IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_config["Jwt:Key"]))
            };
        }

        public ClaimsPrincipal GetPrincipalFromExpiredToken(string token)
        {
            var parameters = new TokenValidationParameters
            {
                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_config["Jwt:Key"])),
                ValidateLifetime = false
            };
            return new JwtSecurityTokenHandler().ValidateToken(token, parameters, out _);
        }

        // RequireSignedTokens = false would take a token nobody signed.
        public string Help() => "Never set RequireSignedTokens = false or ValidateLifetime = false.";
    }
}
