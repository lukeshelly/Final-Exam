"""
Name: Luke Shelly
Program: ShellyLukeFinal.py

This program reads the CISA KEV JSON file. It counts vulnerabilities
for each vendor, shows the vendors with the most KEVs, searches for
vendors, and saves the results in a JSON report.

CRITICAL THINKING:
1. The program opens the JSON file and checks that the information
   needed by the program is there.
2. It looks at each vulnerability and counts the records for each
   vendor. It also counts ransomware entries marked "Known" and
   keeps track of the vendor's products.
3. It sorts vendors by their total number of KEVs, from highest
   to lowest.
4. It searches for a vendor without worrying about capital letters.
   It shows the newest matching records first.
5. It saves the results to a JSON report and opens the report again
   to make sure it can be read.

PSEUDOCODE:
START
    Set the catalog and report filenames.
    Create the analyzer object.
    Load the CISA catalog.
    If the catalog cannot load, show an error and stop.
    Show the catalog version and number of KEVs.
    Count the vendors.
    Ask how many top vendors to show.
    Display the top vendors.
    Ask for vendor names until the user presses Enter.
    Display matching KEVs.
    Save the report.
    Read the report and display a short summary.
END

TEST CASES:
1. Missing catalog file:
   Expected: Show an error and stop safely.
2. Invalid JSON file:
   Expected: Show an invalid JSON error.
3. Enter 3 for the top vendor count:
   Expected: Display three vendors, highest count first.
4. Search for "ivanti":
   Expected: Find Ivanti even though the search is lowercase.
5. Search for "VendorThatDoesNotExist":
   Expected: Display zero matching KEVs.

Keep CISAKEvs.json in the same folder as this program.
Use the catalog file supplied by the instructor.
"""

import json


class ShellyLuke_KEVAnalyzerClass:

    # Set up the class information.
    def __init__(self, file_name):
        self.file_name = file_name
        self.catalogVersion = ""
        self.vulnerabilities = []

    # Open the catalog and load its information.
    def LoadKEVData(self):
        try:
            with open(self.file_name, "r", encoding="utf-8") as file:
                data = json.load(file)

            if "catalogVersion" not in data:
                print("ERROR: catalogVersion is missing.")
                return False

            if "vulnerabilities" not in data:
                print("ERROR: vulnerabilities is missing.")
                return False

            if not isinstance(data["vulnerabilities"], list):
                print("ERROR: vulnerabilities must be a list.")
                return False

            self.catalogVersion = data["catalogVersion"]
            self.vulnerabilities = data["vulnerabilities"]
            return True

        except FileNotFoundError:
            print("ERROR: CISAKEvs.json was not found.")
            return False
        except json.JSONDecodeError:
            print("ERROR: The file is not valid JSON.")
            return False
        except (OSError, TypeError, ValueError) as error:
            print("ERROR: Could not load the file:", error)
            return False

    # Count the KEVs for each vendor.
    def BuildVendorSummary(self):
        vendor_summary = {}

        for kev in self.vulnerabilities:
            vendor = kev.get("vendorProject", "Unknown")
            product = kev.get("product", "")
            ransomware = kev.get("knownRansomwareCampaignUse", "Unknown")

            # Make a summary for a vendor the first time it appears.
            if vendor not in vendor_summary:
                vendor_summary[vendor] = {
                    "TotalKEVs": 0,
                    "RansomwareKnown": 0,
                    "Products": []
                }

            vendor_summary[vendor]["TotalKEVs"] += 1

            if str(ransomware).lower() == "known":
                vendor_summary[vendor]["RansomwareKnown"] += 1

            # Do not add the same product more than once.
            if product != "" and product not in vendor_summary[vendor]["Products"]:
                vendor_summary[vendor]["Products"].append(product)

        return vendor_summary

    # Return the vendors with the most KEVs.
    def GetTopVendors(self, vendor_summary, top_number):
        sorted_vendors = sorted(
            vendor_summary.items(),
            key=lambda item: item[1]["TotalKEVs"],
            reverse=True
        )

        top_vendors = []
        rank = 1

        for vendor_name, details in sorted_vendors[:top_number]:
            vendor_info = {
                "Rank": rank,
                "Vendor": vendor_name,
                "TotalKEVs": details["TotalKEVs"],
                "RansomwareKnown": details["RansomwareKnown"],
                "NumProducts": len(details["Products"])
            }

            top_vendors.append(vendor_info)
            rank += 1

        return top_vendors

    # Search for one vendor. Capital letters do not matter.
    def SearchVendor(self, vendor_name):
        search_name = vendor_name.lower().strip()

        matching_kevs = []

        for kev in self.vulnerabilities:
            catalog_vendor = str(
                kev.get("vendorProject", "")
            ).lower().strip()

            if catalog_vendor == search_name:
                one_kev = {
                    "cveID": kev.get("cveID", ""),
                    "product": kev.get("product", ""),
                    "dateAdded": kev.get("dateAdded", ""),
                    "Ransomware": kev.get(
                        "knownRansomwareCampaignUse", "Unknown"
                    )
                }

                matching_kevs.append(one_kev)

        # Put the newest dates at the top.
        matching_kevs.sort(
            key=lambda item: item["dateAdded"],
            reverse=True
        )

        return matching_kevs

    # Save the report as a JSON file.
    def SaveReport(self, file_name, report):
        try:
            with open(file_name, "w", encoding="utf-8") as file:
                json.dump(report, file, indent=4)

            return True

        except (OSError, TypeError, ValueError) as error:
            print("ERROR: Could not save report:", error)
            return False

    # Open and read the saved report.
    def ReadReport(self, file_name):
        try:
            with open(file_name, "r", encoding="utf-8") as file:
                report = json.load(file)

            return report

        except FileNotFoundError:
            print("ERROR: Report file was not found.")
            return None
        except json.JSONDecodeError:
            print("ERROR: Report file is not valid JSON.")
            return None
        except (OSError, TypeError, ValueError) as error:
            print("ERROR: Could not read report:", error)
            return None


# Print the top vendor information.
def DisplayTopVendors(top_vendors):
    print()
    print("Rank   Vendor                    Total KEVs   Ransomware   Products")
    print("-" * 72)

    for vendor in top_vendors:
        print(
            str(vendor["Rank"]).ljust(7),
            str(vendor["Vendor"])[:24].ljust(25),
            str(vendor["TotalKEVs"]).ljust(12),
            str(vendor["RansomwareKnown"]).ljust(13),
            vendor["NumProducts"]
        )


# Print the results of a vendor search.
def DisplaySearchResults(vendor_name, results):
    print()
    print("Vendor:", vendor_name)
    print("Number of KEVs found:", len(results))

    if len(results) == 0:
        print("No KEVs were found for this vendor.")
    else:
        print("CVE ID               Date Added    Ransomware   Product")
        print("-" * 75)

        # Show up to the 10 newest results.
        for kev in results[:10]:
            print(
                str(kev["cveID"]).ljust(21),
                str(kev["dateAdded"]).ljust(14),
                str(kev["Ransomware"]).ljust(13),
                kev["product"]
            )


# Keep asking until the user enters a number from 1 to 15.
def GetTopNumber():
    while True:
        answer = input("How many top vendors do you want (1-15)? ")

        try:
            number = int(answer)

            if number >= 1 and number <= 15:
                return number

            print("Enter a number from 1 through 15.")

        except ValueError:
            print("Please enter a whole number.")


# Main part of the program.
def main():
    catalog_file = "CISAKEvs.json"
    report_file = "ShellyLukeKEVReport.json"

    analyzer = ShellyLuke_KEVAnalyzerClass(catalog_file)

    print("==============================================")
    print("          CISA KEV VENDOR ANALYZER")
    print("==============================================")

    # Load the catalog before doing the rest of the program.
    if analyzer.LoadKEVData() == False:
        print("The program cannot continue without the catalog.")
        return

    vendor_summary = analyzer.BuildVendorSummary()

    print()
    print("Catalog Version:", analyzer.catalogVersion)
    print("Total KEVs Loaded:", len(analyzer.vulnerabilities))
    print("Number of Different Vendors:", len(vendor_summary))

    # Ask how many vendors the user wants to see.
    top_number = GetTopNumber()
    top_vendors = analyzer.GetTopVendors(vendor_summary, top_number)

    print()
    print("TOP", top_number, "VENDORS")
    DisplayTopVendors(top_vendors)

    # Search for vendors until the user presses Enter.
    vendor_searches = {}

    while True:
        vendor_name = input(
            "\nEnter a vendor name (or press Enter to finish): "
        ).strip()

        if vendor_name == "":
            break

        results = analyzer.SearchVendor(vendor_name)
        DisplaySearchResults(vendor_name, results)

        vendor_searches[vendor_name] = results

    # Put the information into one report.
    report = {
        "CatalogVersion": analyzer.catalogVersion,
        "TotalKEVs": len(analyzer.vulnerabilities),
        "TopVendors": top_vendors,
        "VendorSearches": vendor_searches
    }

    # Save the report, then open it again.
    if analyzer.SaveReport(report_file, report) == True:
        print("\nReport saved as", report_file)

        saved_report = analyzer.ReadReport(report_file)

        if saved_report is not None:
            print("\nREPORT READ BACK")
            print("Catalog Version:", saved_report["CatalogVersion"])
            print("Total KEVs:", saved_report["TotalKEVs"])
            print("Top Vendors Saved:", len(saved_report["TopVendors"]))
            print("Vendor Searches Saved:", len(saved_report["VendorSearches"]))
            print("Report saved and read successfully.")
    else:
        print("The report could not be saved.")


if __name__ == "__main__":
    main()
