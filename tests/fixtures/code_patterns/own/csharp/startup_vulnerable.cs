// Sample for the start-up switches: cookie flags off, CORS for every site with sign-in, the
// developer error page with no development check, the anti-forgery check off everywhere.
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Shop
{
    public class Startup
    {
        public void ConfigureServices(IServiceCollection services)
        {
            services.ConfigureApplicationCookie(options =>
            {
                options.Cookie.HttpOnly = false; // expect: own-cs-cookie
                options.Cookie.SecurePolicy = CookieSecurePolicy.None; // expect: own-cs-cookie
            });
            services.AddCors(options =>
            {
                options.AddPolicy("open", policy =>
                    policy.SetIsOriginAllowed(origin => true).AllowAnyHeader().AllowCredentials()); // expect: own-cs-cors
                options.AddPolicy("wide", policy =>
                {
                    policy.AllowAnyOrigin(); // expect: own-cs-cors
                    policy.AllowCredentials();
                });
            });
            services.AddControllersWithViews(options =>
                options.Filters.Add(new IgnoreAntiforgeryTokenAttribute())); // expect: own-cs-csrf-ignore
        }

        public void Configure(IApplicationBuilder app)
        {
            app.UseDeveloperExceptionPage(); // expect: own-cs-devpage
            app.UseRouting();
        }

        public void SignIn(HttpResponse response, string token)
        {
            var options = new CookieOptions
            {
                HttpOnly = false, // expect: own-cs-cookie
                Secure = false // expect: own-cs-cookie
            };
            response.Cookies.Append("auth_token", token, options);
        }
    }
}
