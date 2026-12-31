package zoomeye

const successCode = 60000

type ZoomEyeResponse struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Total   int             `json:"total"`
	Results []ZoomEyeResult `json:"data"`
}

type ZoomEyeResult struct {
	IP       string `json:"ip"`
	Port     int    `json:"port"`
	Hostname string `json:"hostname"`
}
