package onekey

import (
	"bytes"
	"strings"

	"1api.local/core/internal/redaction"
)

// checkNewPassphrase is asked wherever a passphrase is chosen, never when one
// is typed to open 1Key: whoever has a simple one already must still get in.
func checkNewPassphrase(p []byte) error {
	if len(p) < minPassLen {
		return ErrWeakPassphrase
	}
	if easyToGuess(p) {
		return ErrCommonPassphrase
	}
	return nil
}

// maxTrimmings is how many digits and signs around a common word still leave
// it easy to guess: Summer2024!, password19900512.
const maxTrimmings = 8

// easyToGuess reports passphrases that a guessing program tries first: common
// words with the usual changes (P@ssw0rd1!), rows of keys, repetitions, and
// numbers as short as a date or a phone number. It knows no more than that; a
// passphrase it lets through is not thereby a good one.
func easyToGuess(p []byte) bool {
	b := make([]byte, 0, len(p))
	defer func() { redaction.Wipe(b[:cap(b)]) }()
	for _, c := range p {
		switch {
		case c >= 'A' && c <= 'Z':
			b = append(b, c|0x20)
		case c != ' ' && c != '-' && c != '_' && c != '.':
			b = append(b, c)
		}
	}
	b = onePart(b)
	if len(b) < minPassLen && len(b) < len(p)/2+1 { // little else than repetition or signs
		return true
	}
	return fewKinds(b) || onlyDigits(b) && len(b) <= 10 || onlyRows(b) || commonWord(b)
}

// onePart returns the part that b repeats, or b itself.
func onePart(b []byte) []byte {
	for n := 1; n <= len(b)/2; n++ {
		if len(b)%n == 0 && bytes.Equal(b[n:], b[:len(b)-n]) {
			return b[:n]
		}
	}
	return b
}

func fewKinds(b []byte) bool {
	var seen [256]bool
	n := 0
	for _, c := range b {
		if !seen[c] {
			seen[c] = true
			n++
		}
	}
	return n < 4
}

func onlyDigits(b []byte) bool {
	for _, c := range b {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// Neighbours here, in either direction, make a row.
const keyRows = "abcdefghijklmnopqrstuvwxyz 01234567890 qwertyuiop asdfghjkl zxcvbnm qwertzuiop yxcvbnm azertyuiop qsdfghjklm wxcvbn !@#$%^&*()"

// onlyRows reports up to three rows of at least three keys and nothing else:
// qwertyuiop, abcd1234, aaa111zzz.
func onlyRows(b []byte) bool {
	rows := 0
	for i := 0; i < len(b); rows++ {
		end := i + 1
		for _, back := range []bool{false, true} {
			j := i + 1
			for ; j < len(b); j++ {
				two := [2]byte{b[j-1], b[j]}
				if back {
					two[0], two[1] = two[1], two[0]
				}
				if !strings.Contains(keyRows, string(two[:])) {
					break
				}
			}
			end = max(end, j)
		}
		j := i + 1
		for j < len(b) && b[j] == b[i] {
			j++
		}
		end = max(end, j)
		if end-i < 3 {
			return false
		}
		i = end
	}
	return rows <= 3
}

// commonWord reports a listed word with at most a few digits and signs around
// it, also with the usual signs in place of letters.
func commonWord(b []byte) bool {
	word := make([]byte, 0, len(b))
	defer func() { redaction.Wipe(word[:cap(word)]) }()
	for i := 0; i <= maxTrimmings && i < len(b); i++ {
		for j := len(b); j > i && i+len(b)-j <= maxTrimmings; j-- {
			if commonWords[string(b[i:j])] {
				return true
			}
			for _, one := range []byte("il") { // 1 stands for both
				word = word[:0]
				for _, c := range b[i:j] {
					word = append(word, plainLetter(c, one))
				}
				if commonWords[string(word)] {
					return true
				}
			}
			if isLetter(b[j-1]) {
				break
			}
		}
		if isLetter(b[i]) {
			break
		}
	}
	return false
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 0x80 }

func plainLetter(c, one byte) byte {
	switch c {
	case '0':
		return 'o'
	case '1', '!', '|':
		return one
	case '3':
		return 'e'
	case '4', '@':
		return 'a'
	case '5', '$':
		return 's'
	case '7', '+':
		return 't'
	case '8':
		return 'b'
	case '9':
		return 'g'
	}
	return c
}

// commonWords are what leaked passwords are most often made of, in lower case
// and without spaces.
var commonWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`
password passwort passwords passw pass passphrase passcode parola contrasena motdepasse senha wachtwoord
mypassword mypass newpassword thepassword yourpassword secret topsecret mysecret mysecretpassword
admin administrator adminadmin root toor user username guest test tester testing testtest default changeme
changeit change login logon letmein letmeinnow openup opensesame open access access14 master masterkey
welcome welcometo welcomehome hello hellohello helloworld hellothere goodbye system server computer
internet windows microsoft google facebook apple iphone android samsung linkedin twitter instagram
youtube amazon netflix yahoo gmail hotmail adobe photoshop github onekey 1key onekeypassword 1keypassword
vault bitwarden lastpass keepass crypto bitcoin wallet money
qwerty qwertyuiop qwertz azerty asdf asdfgh asdfghjkl zxcvbn zxcvbnm qwer qwert qwe asd zxc qweasd
qweasdzxc qazwsx qazwsxedc qazxsw wsxedc 1qaz 1qaz2wsx 1qaz2wsx3edc zaq12wsx zaq1xsw2 1q2w3e 1q2w3e4r
1q2w3e4r5t 1q2w3e4r5t6y q1w2e3 q1w2e3r4 q1w2e3r4t5 a1b2c3 a1b2c3d4 a1b2c3d4e5 123qwe 123qweasd
123qweasdzxc 1234qwer qwe123 abc123 abcd1234 123abc 5201314 147258369 159357 741852963 789456123 987654321
abc abcd abcde abcdef abcdefg abcdefgh
iloveyou iloveu iloveyousomuch iloveme ilovegod ilovejesus loveyou loveme lovelove love lover lovely
mylove truelove forever foreverandever always baby babygirl babyboy babe honey sweetheart sweetie sweety
darling angel angels princess prince queen king princesa cutie beautiful gorgeous sexy sexygirl
fuckyou fuckyo fuckoff fuck fucker fuckme asshole bitch bullshit shit pussy dick biteme
monkey dragon tiger lion eagle falcon panther wolf bear shark dolphin horse rabbit bunny kitty kitten
doggy puppy chicken turtle spider snake phoenix butterfly bandit buster bailey bella buddy charlie cookie
cocacola coffee chocolate banana orange cherry strawberry blueberry peanut pepper ginger pumpkin cheese
pizza whiskey tequila vodka
football baseball basketball soccer hockey tennis volleyball softball golf golfer liverpool arsenal chelsea
manchester manunited barcelona realmadrid juventus yankees cowboys steelers packers eagles lakers redsox
rangers raiders broncos cricket
superman batman spiderman ironman wonderwoman starwars startrek skywalker darthvader pokemon pikachu
naruto minecraft fortnite roblox callofduty zelda mario playstation nintendo xbox gandalf hobbit matrix
terminator godzilla harrypotter hogwarts mickey mickeymouse snoopy garfield scooby scoobydoo tigger
shadow sunshine sunflower flower flowers rainbow summer winter autumn spring monday tuesday wednesday
thursday friday saturday sunday january february march april may june july august september october november
december christmas birthday happybirthday holiday vacation weekend
freedom liberty peace heaven hell jesus jesuschrist christ jesuslovesme god godisgood godislove godbless
blessed blessing faith hope grace trinity church bible lucifer satan devil diablo demon
killer hunter ranger warrior ninja samurai knight wizard magic mystic legend hero champion winner victory
success lucky luckyme happy smile smiley crazy whatever nothing something anything trustno trustnoone
trustme noway nopass nopassword idontknow dontknow forgot forget remember
silver golden gold diamond crystal platinum purple yellow green blue black white red pink
blackcat whitehorse redrum bluesky thunder lightning storm hurricane midnight moonlight starlight stardust
mustang ferrari porsche mercedes corvette camaro chevy toyota honda yamaha kawasaki suzuki harley
harleydavidson jaguar subaru nissan bmw audi volkswagen
michael jennifer jessica jordan ashley daniel andrew joshua matthew anthony robert thomas william david
james john joseph richard charles christopher christian nicholas benjamin alexander alexandra alexandre
alex samuel samantha amanda melissa michelle nicole stephanie elizabeth victoria veronica patricia
barbara maria martin george maggie sophie sophia olivia emma emily hannah madison taylor brandon justin
jason kevin brian steven eric ryan austin dakota dallas denver chicago boston newyork london
paris berlin texas florida california canada mexico brazil america american india pakistan australia
germany england scotland ireland france russia china
muhammad mohammed ahmed abdullah krishna ganesh shiva jaishreeram saibaba sairam omsairam bismillah
allah allahuakbar inshallah alhamdulillah
rockyou rockstar rocknroll guitar music musica metallica nirvana slipknot eminem blink beatles
family mother father mommy daddy mom dad brother sister friend friends bestfriend bestfriends
school college teacher student doctor police soldier marine army navy airforce
hacker hacked hacking cyber security secure private public company business office manager
correcthorse correcthorsebatterystaple batterystaple thequickbrownfox tobeornottobe maytheforcebewithyou
`) {
		m[w] = true
	}
	return m
}()
