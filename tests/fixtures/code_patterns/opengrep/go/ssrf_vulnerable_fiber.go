// Sample for sf-go-ssrf: Fiber handlers that fetch an address the request names.
package samples

import (
	"io"
	"net/http"

	"github.com/go-resty/resty/v2"
	"github.com/gofiber/fiber/v2"
)

var rc = resty.New()

func Preview(c *fiber.Ctx) error {
	resp, err := http.Get(c.Query("url")) // expect: sf-go-ssrf
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return c.Send(body)
}

type hook struct {
	Target string `json:"target"`
}

func TestWebhook(c *fiber.Ctx) error {
	var h hook
	if err := c.BodyParser(&h); err != nil {
		return err
	}
	req, _ := http.NewRequest("POST", h.Target, nil) // expect: sf-go-ssrf
	_, err := http.DefaultClient.Do(req)
	return err
}

func Mirror(c *fiber.Ctx) error {
	src := c.Params("src")
	resp, err := rc.R().Get("http://" + src) // expect: sf-go-ssrf
	if err != nil {
		return err
	}
	return c.Send(resp.Body())
}
