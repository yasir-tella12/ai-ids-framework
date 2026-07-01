import {
    LayoutDashboard,
    History,
    Settings,
    HelpCircle,
    LogOut
} from "lucide-react";

export const navigation = [
    {
        title: "Dashboard",
        href: "/",
        icon: LayoutDashboard
    },
    {
        title: "History",
        href: "/history",
        icon: History
    }
];

export const bottomNavigation = [
    {
        title: "Settings",
        href: "#",
        icon: Settings
    },
    {
        title: "Help",
        href: "#",
        icon: HelpCircle
    }
];

export const logoutItem = {
    title: "Log Out",
    href: "#",
    icon: LogOut
};