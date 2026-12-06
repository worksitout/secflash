// Careful version: flags on, named sites for CORS, the developer page only in development,
// and a cookie that holds no sign-in may be read by the page's own script.
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Shop
{
    public class CarefulStartup
    {
        public void ConfigureServices(IServiceCollection services)
        {
            services.ConfigureApplicationCookie(options =>
            {
                options.Cookie.HttpOnly = true;
                options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            });
            services.AddCors(options =>
            {
                options.AddPolicy("site", policy =>
                    policy.WithOrigins("https://app.example.com").AllowAnyHeader().AllowCredentials());
                options.AddPolicy("public", policy => policy.AllowAnyOrigin().AllowAnyHeader());
                options.AddPolicy("feeds", policy => policy.SetIsOriginAllowed(origin => true));
            });
        }

        public void Configure(IApplicationBuilder app, IWebHostEnvironment env)
        {
            if (env.IsDevelopment())
            {
                app.UseDeveloperExceptionPage();
                app.UseCors(policy => policy.AllowAnyOrigin().AllowCredentials());
            }
            else
            {
                app.UseExceptionHandler("/Error");
            }
            if (env.IsDevelopment()) app.UseDatabaseErrorPage();
        }

        public void ConfigureOther(IApplicationBuilder app, IWebHostEnvironment env)
        {
            if (!env.IsDevelopment())
            {
                app.UseExceptionHandler("/Error");
                app.UseHsts();
            }
            else
            {
                app.UseDeveloperExceptionPage();
            }
#if DEBUG
            app.UseDeveloperExceptionPage();
#endif
        }

        public void RememberTheme(HttpResponse response, string theme)
        {
            var options = new CookieOptions { HttpOnly = false, Secure = true };
            response.Cookies.Append("theme", theme, options);
        }

        // app.UseDeveloperExceptionPage(); was here before the check above.
        public string Advice() => "Never ship options.Cookie.HttpOnly = false;";
    }
}
