<?php

namespace Thenexxuz\Agent;

use BadMethodCallException;
use Detection\MobileDetect;
use Jaybizzle\CrawlerDetect\CrawlerDetect;

class Agent extends MobileDetect
{
    /**
     * List of desktop devices.
     * @var array
     */
    protected static $desktopDevices = [
        'HUAWEI' => 'HUAWEI',
        'HONOR' => 'HONOR',
        'vivo' => 'vivo [\w+]',
        'OPPO' => 'OPPO [\w+]',
        'Redmi' => 'Redmi [\w+]',
        'MI' => 'MI [\w+]',
        'Macintosh' => 'Macintosh',
    ];

    /**
     * List of known tablet devices.
     * @var array
     */
    protected static  $additionalTabletDevices = [
        'Samsung' => 'SM-T385',
    ];

    /**
     * List of additional phone devices.
     * @var array
     */
    protected static $additionalPhoneDevices = [
        'Samsung' => 'SM-C5010',
    ];

    /**
     * List of additional operating systems.
     * @var array
     */
    protected static $additionalOperatingSystems = [
        'Windows' => 'Windows NT|Windows',
        'Windows NT' => 'Windows NT',
        'Ubuntu' => 'Ubuntu',
        'Debian' => 'Debian',
        'ArchLinux' => 'Arch Linux|Archlinux',
        'RedHat' => 'Red Hat|RedHat',
        'Fedora' => 'Fedora',
        'ChromeOS' => 'CrOS',
        'FreeBSD' => 'FreeBSD',
        'OpenBSD' => 'OpenBSD',
        'NetBSD' => 'NetBSD',
        'Solaris' => 'Solaris',
        'Linux' => 'Linux',
        'OS X' => 'Mac OS X',
        'Macintosh' => 'Macintosh',
    ];

    /**
     * List of additional browsers.
     * @var array
     */
    protected static $additionalBrowsers = [
        'MicroMessenger' => 'MicroMessenger',
        'QQ' => 'QQ/[.0-9]+',
        'Weibo' => 'Weibo',
        'Alipay' => 'AliApp\(AP/[.0-9]+\)',
        'Taobao' => 'AliApp\(TB/[.0-9]+\)',
        'Opera Mini' => 'Opera Mini',
        'Opera' => 'Opera|OPR',
        'Edge' => 'Edge',
        'UCBrowser' => 'UCBrowser',
        'YandexBrowser' => 'YaBrowser',
        'Vivaldi' => 'Vivaldi',
        'Brave' => 'Brave',
        'DuckDuckGo' => 'DuckDuckGo',
        'Chromium' => 'Chromium',
        'Chrome' => 'Chrome',
        'Firefox' => 'Firefox',
        'Safari' => 'Safari',
        'IE' => 'MSIE|IEMobile|MSIEMobile|Trident/[.0-9]+',
        'Netscape' => 'Netscape',
        'Mozilla' => 'Mozilla',
    ];

    /**
     * List of additional properties.
     * @var array
     */
    protected static $additionalProperties = [
        // Operating systems
        'Windows' => 'Windows NT [VER]',
        'Windows NT' => 'Windows NT [VER]',
        'OS X' => 'OS X [VER]',
        'BlackBerryOS' => ['BlackBerry[\w]+/[VER]', 'BlackBerry.*Version/[VER]', 'Version/[VER]'],
        'AndroidOS' => 'Android [VER]',
        'ChromeOS' => 'CrOS x86_64 [VER]',

        // Browsers
        'Opera Mini' => 'Opera Mini/[VER]',
        'Opera' => [' OPR/[VER]', 'Opera Mini/[VER]', 'Version/[VER]', 'Opera [VER]'],
        'Netscape' => 'Netscape/[VER]',
        'Mozilla' => 'rv:[VER]',
        'IE' => ['IEMobile/[VER];', 'IEMobile [VER]', 'MSIE [VER];', 'rv:[VER]'],
        'Edge' => 'Edge/[VER]',
        'Vivaldi' => 'Vivaldi/[VER]',
        'YandexBrowser' => 'YaBrowser/[VER]',
        'MicroMessenger' => 'MicroMessenger/[VER]',
        'QQ' => 'QQ/[VER]',
        'Weibo' => 'weibo__[VER]__(iphone|android)__[\w+]',
        'Alipay' => 'AliApp\(AP/[VER]\)',
        'Taobao' => 'AliApp\(TB/[VER]\)',
    ];

    /**
     * @var CrawlerDetect
     */
    protected static $crawlerDetect;

    /**
     * Get all detection rules. These rules include the additional
     * platforms and browsers and utilities.
     * @return array
     */
    public static function getDetectionRulesExtended(): array
    {
        return (new static())->getRules();
    }

    public function getRules(): array
    {
        return static::mergeRules(
            parent::getRules(),
            static::$additionalPhoneDevices ?? []
        );
    }

    public function is(string $ruleName): bool
    {
        if (parent::is($ruleName)) {
            return true;
        }

        $extendedRules = static::mergeRules(
            parent::getRules(),
            static::$desktopDevices,
            static::$additionalOperatingSystems,
            static::$additionalBrowsers
        );

        return $this->matchRuleAgainstRules($ruleName, $extendedRules);
    }

    protected function matchRuleAgainstRules(string $ruleName, array $rules): bool
    {
        $ruleName = strtolower($ruleName);
        $_rules = array_change_key_case($rules);

        if (empty($_rules[$ruleName])) {
            return false;
        }

        $regexString = $_rules[$ruleName];
        if (is_array($regexString)) {
            $regexString = implode('|', $regexString);
        }

        return $this->match($regexString, $this->getUserAgent());
    }

    public static function getPhoneDevices(): array
    {
        return static::mergeRules(parent::getPhoneDevices(), static::$additionalPhoneDevices ?? []);
    }

    /**
     * @return CrawlerDetect
     */
    public function getCrawlerDetect()
    {
        if (static::$crawlerDetect === null) {
            static::$crawlerDetect = new CrawlerDetect();
        }

        return static::$crawlerDetect;
    }

    public static function getBrowsers(): array
    {
        return static::mergeRules(
            static::$additionalBrowsers,
            static::$browsers
        );
    }

    public static function getOperatingSystems(): array
    {
        return static::mergeRules(
            static::$operatingSystems,
            static::$additionalOperatingSystems
        );
    }

    public static function getPlatforms(): array
    {
        return static::mergeRules(
            static::$operatingSystems,
            static::$additionalOperatingSystems
        );
    }

    public static function getDesktopDevices(): array
    {
        return static::$desktopDevices;
    }

    public static function getProperties(): array
    {
        return static::mergeRules(
            static::$additionalProperties,
            static::$properties
        );
    }

    /**
     * Get accept languages.
     * @param string $acceptLanguage
     * @return array
     */
    public function languages($acceptLanguage = null)
    {
        if ($acceptLanguage === null) {
            $acceptLanguage = $this->getHttpHeader('HTTP_ACCEPT_LANGUAGE');
        }

        if (!$acceptLanguage) {
            return [];
        }

        $languages = [];

        // Parse accept language string.
        foreach (explode(',', $acceptLanguage) as $piece) {
            $parts = explode(';', $piece);
            $language = strtolower($parts[0]);
            $priority = empty($parts[1]) ? 1. : floatval(str_replace('q=', '', $parts[1]));

            $languages[$language] = $priority;
        }

        // Sort languages by priority.
        arsort($languages);

        return array_keys($languages);
    }

    /**
     * Match a detection rule and return the matched key.
     * @param  array $rules
     * @param  string|null $userAgent
     * @return string|false
     */
    protected function findDetectionRulesAgainstUA(array $rules, $userAgent = null)
    {
        // Loop given rules
        foreach ($rules as $key => $regex) {
            if (empty($regex)) {
                continue;
            }

            if (is_array($regex)) {
                foreach ($regex as $regexString) {
                    if ($this->match($regexString, $userAgent)) {
                        return $key ?: reset($this->matchesArray);
                    }
                }
            } elseif ($this->match($regex, $userAgent)) {
                return $key ?: reset($this->matchesArray);
            }
        }

        return false;
    }

    /**
     * Get the browser name.
     * @param  string|null $userAgent
     * @return string
     */
    public function browser($userAgent = null)
    {
        return $this->findDetectionRulesAgainstUA(static::getBrowsers(), $userAgent ?: $this->getUserAgent());
    }

    /**
     * Get the platform name.
     * @param  string|null $userAgent
     * @return string|false
     */
    public function platform($userAgent = null)
    {
        return $this->findDetectionRulesAgainstUA(static::getPlatforms(), $userAgent ?: $this->getUserAgent());
    }

    /**
     * Get the device name.
     * @param  string|null $userAgent
     * @return string
     */
    public function device($userAgent = null)
    {
        $rules = static::mergeRules(
            static::getDesktopDevices(),
            static::getPhoneDevices(),
            static::getTabletDevices()
        );

        return $this->findDetectionRulesAgainstUA($rules, $userAgent ?: $this->getUserAgent());
    }

    /**
     * Check if the device is a desktop computer.
     * @param  string|null $userAgent deprecated
     * @param  array $httpHeaders deprecated
     * @return bool
     */
    public function isDesktop($userAgent = null, $httpHeaders = null): bool
    {
        if ($userAgent !== null) {
            $this->setUserAgent($userAgent);
        }

        if ($httpHeaders !== null) {
            $this->setHttpHeaders($httpHeaders);
        }

        return !$this->isMobile() && !$this->isTablet() && !$this->isRobot();
    }

    /**
     * Check if the device is a mobile phone.
     * @param  string|null $userAgent deprecated
     * @param  array|null $httpHeaders deprecated
     * @return bool
     */
    public function isPhone($userAgent = null, $httpHeaders = null): bool
    {
        if ($userAgent !== null) {
            $this->setUserAgent($userAgent);
        }

        if ($httpHeaders !== null) {
            $this->setHttpHeaders($httpHeaders);
        }

        return $this->isMobile() && !$this->isTablet();
    }

    /**
     * Check if the device is a tablet.
     * Return true if any type of tablet device is detected.
     *
     * @return bool
     */
    public function isTablet(): bool
    {
        // Check specifically for cloudfront headers if the useragent === 'Amazon CloudFront'
        if ($this->getUserAgent() === 'Amazon CloudFront') {
            $cfHeaders = $this->getCloudFrontHttpHeaders();
            if (array_key_exists('HTTP_CLOUDFRONT_IS_TABLET_VIEWER', $cfHeaders) && $cfHeaders['HTTP_CLOUDFRONT_IS_TABLET_VIEWER'] === 'true') {
                return true;
            }
        }

        $tablets = array_merge(static::$tabletDevices, static::$additionalTabletDevices);

        foreach ($tablets as $_regex) {
            if (is_array($_regex)) {
                foreach ($_regex as $regexString) {
                    if ($this->match($regexString, $this->getUserAgent())) {
                        return true;
                    }
                }
            } elseif ($this->match($_regex, $this->getUserAgent())) {
                return true;
            }
        }

        return false;
    }

    /**
     * Get the robot name.
     * @param  string|null $userAgent
     * @return string|bool
     */
    public function robot($userAgent = null)
    {
        if ($this->getCrawlerDetect()->isCrawler($userAgent ?: $this->userAgent)) {
            return ucfirst($this->getCrawlerDetect()->getMatches());
        }

        return false;
    }

    /**
     * Check if device is a robot.
     * @param  string|null $userAgent
     * @return bool
     */
    public function isRobot($userAgent = null)
    {
        return $this->getCrawlerDetect()->isCrawler($userAgent ?: $this->userAgent);
    }

    /**
     * Get the device type
     * @param null $userAgent
     * @param null $httpHeaders
     * @return string
     */
    public function deviceType($userAgent = null, $httpHeaders = null)
    {
        if ($this->isDesktop($userAgent, $httpHeaders)) {
            return "desktop";
        } elseif ($this->isPhone($userAgent, $httpHeaders)) {
            return "phone";
        } elseif ($this->isTablet($userAgent, $httpHeaders)) {
            return "tablet";
        } elseif ($this->isRobot($userAgent)) {
            return "robot";
        }

        return "other";
    }

    public function version(string $propertyName, string $type = self::VERSION_TYPE_STRING): float|bool|string
    {
        if (empty($propertyName)) {
            return false;
        }

        // set the $type to the default if we don't recognize the type
        if ($type !== self::VERSION_TYPE_STRING && $type !== self::VERSION_TYPE_FLOAT) {
            $type = self::VERSION_TYPE_STRING;
        }

        $properties = self::getProperties();

        // Check if the property exists in the properties array.
        if (true === isset($properties[$propertyName])) {

            // Prepare the pattern to be matched.
            // Make sure we always deal with an array (string is converted).
            $properties[$propertyName] = (array) $properties[$propertyName];

            foreach ($properties[$propertyName] as $propertyMatchString) {
                if (is_array($propertyMatchString)) {
                    $propertyMatchString = implode("|", $propertyMatchString);
                }

                $propertyPattern = str_replace('[VER]', static::VERSION_REGEX, $propertyMatchString);

                // Identify and extract the version.
                preg_match(sprintf('#%s#is', $propertyPattern), $this->userAgent, $match);

                if (false === empty($match[1])) {
                    $version = ($type === self::VERSION_TYPE_FLOAT ? $this->prepareVersionNo($match[1]) : $match[1]);

                    return $version;
                }
            }
        }

        return false;
    }

    /**
     * Merge multiple rules into one array.
     * @param array $all
     * @return array
     */
    protected static function mergeRules(...$all)
    {
        $merged = [];

        foreach ($all as $rules) {
            foreach ($rules as $key => $value) {
                if (empty($merged[$key])) {
                    $merged[$key] = $value;
                } elseif (is_array($merged[$key])) {
                    $merged[$key][] = $value;
                } else {
                    $merged[$key] .= '|' . $value;
                }
            }
        }

        return $merged;
    }

    /**
     * @inheritdoc
     */
    public function __call(string $name, array $arguments): bool
    {
        return parent::__call($name, $arguments);
    }
}
