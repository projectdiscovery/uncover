package sources

type Keys struct {
	CensysToken     string
	CensysOrgId     string
	Shodan          string
	FofaEmail       string
	FofaKey         string
	QuakeToken      string
	HunterToken     string
	ZoomEyeHost     string
	ZoomEyeToken    string
	NetlasToken     string
	CriminalIPToken string
	PublicwwwToken  string
	HunterHowToken  string
	GoogleKey       string
	GoogleCX        string
	OdinToken       string
	OnypheKey       string
	DriftnetToken   string
	GreyNoiseKey    string
	Daydaymap       string
	NerdyDataToken  string
	SubdomainCenter string
	ModatKey        string
	SearchApiKey    string
}

func (keys Keys) Empty() bool {
	return keys.CensysOrgId == "" &&
		keys.CensysToken == "" &&
		keys.Shodan == "" &&
		keys.FofaEmail == "" &&
		keys.FofaKey == "" &&
		keys.QuakeToken == "" &&
		keys.HunterToken == "" &&
		keys.ZoomEyeToken == "" &&
		keys.NetlasToken == "" &&
		keys.CriminalIPToken == "" &&
		keys.PublicwwwToken == "" &&
		keys.HunterHowToken == "" &&
		keys.GoogleKey == "" &&
		keys.GoogleCX == "" &&
		keys.OdinToken == "" &&
		keys.OnypheKey == "" &&
		keys.DriftnetToken == "" &&
		keys.GreyNoiseKey == "" &&
		keys.Daydaymap == "" &&
		keys.NerdyDataToken == "" &&
		keys.SubdomainCenter == "" &&
		keys.ModatKey == "" &&
		keys.SearchApiKey == ""
}

func (keys Keys) HasKeysFor(agent string) bool {
	switch agent {
	case "shodan":
		return keys.Shodan != ""
	case "censys":
		return keys.CensysToken != "" && keys.CensysOrgId != ""
	case "fofa":
		return keys.FofaKey != ""
	case "hunter":
		return keys.HunterToken != ""
	case "quake":
		return keys.QuakeToken != ""
	case "zoomeye":
		return keys.ZoomEyeToken != ""
	case "netlas":
		return keys.NetlasToken != ""
	case "criminalip":
		return keys.CriminalIPToken != ""
	default:
		return false
	}
}
